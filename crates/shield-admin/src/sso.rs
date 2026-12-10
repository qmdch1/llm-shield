//! Single sign-on for the admin API (`admin.jwt`): bearer tokens issued by
//! the organisation's identity provider.
//!
//! The admin API does not verify JWTs itself (it does not depend on the
//! proxy, which has the verifier): an [`AdminSso`] given to
//! [`crate::AdminState::with_sso`] does that, and turns the verified claims
//! into an administrator with [`map_claims`] (the binary's adapter on
//! `shield_proxy::jwt`). The rules of [`map_claims`]:
//!
//! - id: the `admin.jwt.id_claim` claim (top level; a non-empty string
//!   without control, bidi or zero-width characters), clipped to
//!   [`MAX_ID_CHARS`] characters and written to the audit trail as
//!   `sso:<value>`;
//! - role: the highest role (admin > operator > auditor) whose list in
//!   `admin.jwt.roles` contains one of the values of `admin.jwt.role_claim`
//!   (a string or an array of strings); no match is refused;
//! - `admin.jwt.require_amr` not empty: the `amr` claim (an array of
//!   strings, or one string) must contain at least one of its values;
//! - the session ends at the token's `exp`.
//!
//! The role claim is looked up as it is first (namespaced claims such as
//! `https://corp.example/roles` contain dots), then as a dotted path into
//! objects (`realm_access.roles`).

use std::future::Future;
use std::pin::Pin;

use serde_json::{Map, Value};
use shield_config::{AdminJwtConfig, AdminRole};
use shield_core::datetime::{self, UtcDateTime};

/// Prefix of the administrator ids of single sign-on tokens; no
/// `admin.tokens` id may start with it.
pub const SSO_ID_PREFIX: &str = "sso:";
/// Longest id claim value kept (characters); longer values are clipped.
pub const MAX_ID_CHARS: usize = 128;

/// What [`AdminSso::authenticate`] returns.
pub type SsoFuture<'a> =
    Pin<Box<dyn Future<Output = Option<Result<SsoAdmin, String>>> + Send + 'a>>;

/// An authenticator for bearer tokens that are not `admin.tokens` (single
/// sign-on). Asked only when the bearer token matches no admin token.
pub trait AdminSso: Send + Sync + 'static {
    /// `None`: not a token of this authenticator (refused like an unknown
    /// token). `Some(Err(reason))`: refused; the reason goes to the server
    /// log only (never a token). `Some(Ok(admin))`: authenticated.
    fn authenticate<'a>(&'a self, bearer: &'a str) -> SsoFuture<'a>;
}

/// An administrator authenticated by single sign-on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsoAdmin {
    /// `sso:<id claim>` (see [`SsoAdmin::new`]).
    pub id: String,
    pub role: AdminRole,
    /// The token's `exp`.
    pub expires_at: Option<UtcDateTime>,
    /// The identity provider reported one of `admin.jwt.require_amr` (a
    /// second factor at the identity provider); shown by `whoami`.
    pub mfa: bool,
}

impl SsoAdmin {
    /// From the id claim's value: refused when empty or when it holds a
    /// control, bidi or zero-width character; clipped to
    /// [`MAX_ID_CHARS`]; prefixed with [`SSO_ID_PREFIX`].
    pub fn new(
        id_claim_value: &str,
        role: AdminRole,
        expires_at: Option<UtcDateTime>,
        mfa: bool,
    ) -> Result<Self, String> {
        let v = id_claim_value.trim();
        if v.is_empty() {
            return Err("the id claim is empty".into());
        }
        if v.chars().any(unsafe_id_char) {
            return Err("the id claim holds control, bidi or zero-width characters".into());
        }
        let clipped: String = v.chars().take(MAX_ID_CHARS).collect();
        Ok(Self {
            id: format!("{SSO_ID_PREFIX}{clipped}"),
            role,
            expires_at,
            mfa,
        })
    }
}

/// `id` is what [`SsoAdmin::new`] produces (the admin API checks what an
/// [`AdminSso`] returns).
pub(crate) fn valid_id(id: &str) -> bool {
    id.strip_prefix(SSO_ID_PREFIX).is_some_and(|v| {
        !v.trim().is_empty() && v.chars().count() <= MAX_ID_CHARS && !v.chars().any(unsafe_id_char)
    })
}

/// Characters an administrator id must not hold: they would make audit
/// rows misleading on a terminal (control, bidi and zero-width marks).
fn unsafe_id_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// The claim `name`: the key itself, else a dotted path into objects.
pub fn claim<'a>(claims: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    if let Some(v) = claims.get(name) {
        return Some(v);
    }
    let mut parts = name.split('.');
    let mut cur = claims.get(parts.next()?)?;
    for p in parts {
        cur = cur.as_object()?.get(p)?;
    }
    Some(cur)
}

/// A claim that is a string or an array of strings, as a list. `None`
/// for anything else (also an array with a non-string element).
fn strings(v: &Value) -> Option<Vec<&str>> {
    match v {
        Value::String(s) => Some(vec![s.as_str()]),
        Value::Array(list) => list.iter().map(Value::as_str).collect(),
        _ => None,
    }
}

/// The highest role whose `admin.jwt.roles` list holds one of `values`.
pub fn role_of(cfg: &AdminJwtConfig, values: &[&str]) -> Option<AdminRole> {
    let has = |list: &[String]| values.iter().any(|v| list.iter().any(|l| l == v));
    if has(&cfg.roles.admin) {
        Some(AdminRole::Admin)
    } else if has(&cfg.roles.operator) {
        Some(AdminRole::Operator)
    } else if has(&cfg.roles.auditor) {
        Some(AdminRole::Auditor)
    } else {
        None
    }
}

/// The administrator of verified token claims (signature, `iss`, `aud`,
/// `exp` and `nbf` already checked by the verifier); the rules are in the
/// module docs. The error is for the server log.
pub fn map_claims(cfg: &AdminJwtConfig, claims: &Map<String, Value>) -> Result<SsoAdmin, String> {
    // A top-level claim (the verifier checks it as its user claim).
    let id = match claims.get(&cfg.id_claim) {
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return Err(format!("claim {:?} is not a string", cfg.id_claim)),
        None => return Err(format!("claim {:?} is missing", cfg.id_claim)),
    };
    let role_values = match claim(claims, &cfg.role_claim) {
        None => return Err(format!("claim {:?} is missing", cfg.role_claim)),
        Some(v) => strings(v).ok_or_else(|| {
            format!(
                "claim {:?} is not a string or an array of strings",
                cfg.role_claim
            )
        })?,
    };
    let role = role_of(cfg, &role_values).ok_or_else(|| {
        format!(
            "claim {:?} matches no role in admin.jwt.roles",
            cfg.role_claim
        )
    })?;
    let mfa = !cfg.require_amr.is_empty();
    if mfa {
        let amr = claims.get("amr").and_then(strings).unwrap_or_default();
        if !cfg.require_amr.iter().any(|r| amr.contains(&r.as_str())) {
            return Err(format!(
                "the amr claim contains none of admin.jwt.require_amr ({})",
                cfg.require_amr.join(", ")
            ));
        }
    }
    let expires_at = match claims.get("exp") {
        Some(Value::Number(n)) => n.as_f64().and_then(exp_time),
        _ => None,
    };
    SsoAdmin::new(id, role, expires_at, mfa)
}

/// Unix seconds (`exp`, possibly fractional) as a time, rounded down.
fn exp_time(secs: f64) -> Option<UtcDateTime> {
    if !secs.is_finite() {
        return None;
    }
    let ms = (secs.floor() * 1000.0).clamp(i64::MIN as f64, i64::MAX as f64) as i64;
    datetime::from_unix_millis(ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cfg() -> AdminJwtConfig {
        serde_yaml::from_str(
            "issuer: https://sso.corp.local/realms/corp\n\
             audience: [llm-shield-admin]\n\
             jwks_url: https://sso.corp.local/certs\n\
             id_claim: preferred_username\n\
             role_claim: realm_access.roles\n\
             roles: { admin: [shield-admin], operator: [shield-ops, ops2], auditor: [shield-audit] }\n",
        )
        .unwrap()
    }

    fn obj(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn role_mapping_with_dotted_path_and_highest_role() {
        let c = cfg();
        let a = map_claims(
            &c,
            &obj(json!({"preferred_username": "kim", "exp": 1_900_000_000,
                        "realm_access": {"roles": ["offline_access", "shield-audit", "ops2"]}})),
        )
        .unwrap();
        assert_eq!(a.id, "sso:kim");
        assert_eq!(a.role, AdminRole::Operator);
        assert!(!a.mfa);
        assert_eq!(
            a.expires_at.map(datetime::format_rfc3339).as_deref(),
            Some("2030-03-17T17:46:40Z")
        );
        let a = map_claims(
            &c,
            &obj(json!({"preferred_username": "lee",
                        "realm_access": {"roles": ["shield-audit", "shield-admin"]}})),
        )
        .unwrap();
        assert_eq!(a.role, AdminRole::Admin);
        assert_eq!(a.expires_at, None);
        // A single string.
        let a = map_claims(
            &c,
            &obj(json!({"preferred_username": "park", "realm_access": {"roles": "shield-audit"}})),
        )
        .unwrap();
        assert_eq!(a.role, AdminRole::Auditor);
    }

    #[test]
    fn namespaced_claim_names_are_looked_up_first() {
        let mut c = cfg();
        c.role_claim = "https://corp.example/roles".into();
        let a = map_claims(
            &c,
            &obj(
                json!({"preferred_username": "kim", "https://corp.example/roles": ["shield-ops"]}),
            ),
        )
        .unwrap();
        assert_eq!(a.role, AdminRole::Operator);
        c.role_claim = "groups".into();
        c.id_claim = "email".into();
        let a = map_claims(
            &c,
            &obj(json!({"email": "choi@corp.example", "groups": ["shield-admin"]})),
        )
        .unwrap();
        assert_eq!(a.id, "sso:choi@corp.example");
        // The id claim is a top-level claim only.
        c.id_claim = "user.name".into();
        let err = map_claims(
            &c,
            &obj(json!({"user": {"name": "choi"}, "groups": ["shield-admin"]})),
        )
        .unwrap_err();
        assert!(err.contains("missing"), "{err}");
    }

    #[test]
    fn refusals() {
        let c = cfg();
        let roles = json!({"roles": ["shield-ops"]});
        for (claims, want) in [
            (json!({"realm_access": roles}), "missing"),
            (
                json!({"preferred_username": 7, "realm_access": roles}),
                "not a string",
            ),
            (
                json!({"preferred_username": "  ", "realm_access": roles}),
                "empty",
            ),
            (
                json!({"preferred_username": "kim\u{202E}nimda", "realm_access": roles}),
                "bidi",
            ),
            (
                json!({"preferred_username": "kim\nx", "realm_access": roles}),
                "control",
            ),
            (json!({"preferred_username": "kim"}), "missing"),
            (
                json!({"preferred_username": "kim", "realm_access": {"roles": ["other"]}}),
                "matches no role",
            ),
            (
                json!({"preferred_username": "kim", "realm_access": {"roles": ["shield-ops", 1]}}),
                "array of strings",
            ),
            (
                json!({"preferred_username": "kim", "realm_access": {"roles": {"x": 1}}}),
                "array of strings",
            ),
            (
                json!({"preferred_username": "kim", "realm_access": {"roles": []}}),
                "matches no role",
            ),
            // Case matters.
            (
                json!({"preferred_username": "kim", "realm_access": {"roles": ["SHIELD-OPS"]}}),
                "matches no role",
            ),
        ] {
            let err = map_claims(&c, &obj(claims.clone())).unwrap_err();
            assert!(err.contains(want), "{claims}: {err}");
        }
    }

    #[test]
    fn require_amr() {
        let mut c = cfg();
        c.require_amr = vec!["mfa".into(), "otp".into()];
        let base = json!({"preferred_username": "kim", "realm_access": {"roles": ["shield-ops"]}});
        let with = |amr: Value| {
            let mut v = base.clone();
            v["amr"] = amr;
            obj(v)
        };
        let a = map_claims(&c, &with(json!(["pwd", "otp"]))).unwrap();
        assert!(a.mfa);
        assert!(map_claims(&c, &with(json!("mfa"))).unwrap().mfa);
        for bad in [
            json!(["pwd"]),
            json!([]),
            json!(null),
            json!(["pwd", 3, "otp"]),
        ] {
            let err = map_claims(&c, &with(bad.clone())).unwrap_err();
            assert!(err.contains("require_amr"), "{bad}: {err}");
        }
        let err = map_claims(&c, &obj(base)).unwrap_err();
        assert!(err.contains("require_amr"), "{err}");
    }

    #[test]
    fn ids_are_prefixed_clipped_and_checked() {
        let long = "x".repeat(500);
        let a = SsoAdmin::new(&long, AdminRole::Auditor, None, false).unwrap();
        assert_eq!(a.id.len(), SSO_ID_PREFIX.len() + MAX_ID_CHARS);
        assert!(valid_id(&a.id));
        let a = SsoAdmin::new(" 김철수@corp ", AdminRole::Auditor, None, false).unwrap();
        assert_eq!(a.id, "sso:김철수@corp");
        assert!(valid_id(&a.id));
        for bad in ["kim", "sso:", "sso:  ", "sso:a\u{200B}b", "sso:a\tb"] {
            assert!(!valid_id(bad), "{bad:?}");
        }
        assert!(!valid_id(&format!("sso:{}", "y".repeat(MAX_ID_CHARS + 1))));
    }
}
