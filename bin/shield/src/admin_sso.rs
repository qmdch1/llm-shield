//! Single sign-on for the admin API (`admin.jwt`): the
//! [`shield_admin::AdminSso`] of JWTs issued by the organisation's
//! identity provider.
//!
//! A thin adapter: the proxy's JWT verifier (`shield_proxy::jwt`, the one
//! `auth.jwt` uses) checks signature, `iss`, `aud`, `exp` and `nbf`
//! (asymmetric algorithms only, JWKS or PEM keys), and
//! [`shield_admin::sso::map_claims`] turns the verified claims into the
//! administrator (`sso:<id claim>`, role from the role claim,
//! `require_amr`, session end = `exp`). A bearer token that does not look
//! like a JWT is not one of its tokens (`None`).
//!
//! On top of the identity provider's own word, Shield keeps a [`Policy`]
//! of its own: `admin.jwt.revoked` (administrators and single tokens that
//! are refused although their token verifies: the way to shut someone out
//! before the token expires) and `admin.jwt.max_age_s` (the longest time
//! since `iat`). `shield reload` replaces the policy
//! ([`JwtAdminSso::set_policy`]); the keys, the issuer and the claim
//! mapping need a restart.
//!
//! Wiring (main): `AdminState::with_sso(admin_sso::build(jwt)?)` when
//! `admin.jwt` is set, and the same `Arc` to the reload controller.

use std::collections::HashSet;
use std::sync::{Arc, RwLock};

use shield_admin::sso::{map_claims, SsoFuture};
use shield_admin::AdminSso;
use shield_config::AdminJwtConfig;
use shield_proxy::jwt::{looks_like_jwt, JwtVerifier, VerifiedToken};

/// Prefix of an `admin.jwt.revoked` entry that names one token by its
/// `jti` claim; any other entry is a value of the id claim.
const JTI_PREFIX: &str = "jti:";

/// JWT single sign-on (`admin.jwt`).
pub struct JwtAdminSso {
    cfg: AdminJwtConfig,
    verifier: JwtVerifier,
    /// Replaced as a whole by a reload; read once per authentication.
    policy: RwLock<Arc<Policy>>,
}

/// What Shield refuses although the identity provider's token verifies
/// (`admin.jwt.revoked`, `admin.jwt.max_age_s`).
#[derive(Debug, Default, PartialEq, Eq)]
struct Policy {
    /// Refused values of the id claim.
    ids: HashSet<String>,
    /// Refused `jti` values.
    jtis: HashSet<String>,
    max_age_s: Option<u64>,
    /// `admin.jwt.leeway_s`: clock skew allowed for `iat`.
    leeway_s: u64,
}

impl Policy {
    fn from_config(cfg: &AdminJwtConfig) -> Self {
        let mut p = Policy {
            max_age_s: cfg.max_age_s,
            leeway_s: cfg.leeway_s,
            ..Policy::default()
        };
        for entry in cfg.revoked.iter().map(|e| e.trim()) {
            match entry.strip_prefix(JTI_PREFIX) {
                Some(jti) => p.jtis.insert(jti.to_string()),
                None => p.ids.insert(entry.to_string()),
            };
        }
        p
    }

    /// The reason `token` (verified) is refused at `now` (unix seconds), if
    /// it is. The reason names the rule, never a token or a claim value.
    fn refusal(&self, token: &VerifiedToken, now: f64) -> Option<&'static str> {
        if self.ids.contains(token.user.trim()) {
            return Some("the administrator is listed in admin.jwt.revoked");
        }
        if !self.jtis.is_empty() {
            if let Some(jti) = token.claims.get("jti").and_then(|v| v.as_str()) {
                if self.jtis.contains(jti) {
                    return Some("the token (jti) is listed in admin.jwt.revoked");
                }
            }
        }
        if let Some(max) = self.max_age_s {
            let Some(iat) = token.claims.get("iat").and_then(|v| v.as_f64()) else {
                return Some("admin.jwt.max_age_s is set and the token has no iat");
            };
            if now - iat > (max + self.leeway_s) as f64 {
                return Some("the token was issued longer ago than admin.jwt.max_age_s");
            }
        }
        None
    }
}

/// The authenticator for `admin.jwt`: reads the PEM keys now (or prepares
/// the JWKS cache; keys are fetched on first use). The error names the
/// file or URL problem.
pub fn build(cfg: &AdminJwtConfig) -> Result<Arc<JwtAdminSso>, String> {
    build_with_proxy(cfg, None)
}

/// [`build`] with the JWKS fetched through `proxy` (`auth.key_fetch_proxy`,
/// like the keys of `auth.jwt` and `auth.cloudflare_access`).
pub fn build_with_proxy(
    cfg: &AdminJwtConfig,
    proxy: Option<&str>,
) -> Result<Arc<JwtAdminSso>, String> {
    let verifier = JwtVerifier::with_proxy(&cfg.verifier_config(), proxy)
        .map_err(|e| format!("admin.jwt: {e}"))?;
    Ok(Arc::new(JwtAdminSso {
        cfg: cfg.clone(),
        verifier,
        policy: RwLock::new(Arc::new(Policy::from_config(cfg))),
    }))
}

/// [`build`], as the admin API takes it.
pub fn from_config(cfg: &AdminJwtConfig) -> Result<Arc<dyn AdminSso>, String> {
    build(cfg).map(|sso| sso as Arc<dyn AdminSso>)
}

impl JwtAdminSso {
    /// Replaces `admin.jwt.revoked` and `admin.jwt.max_age_s` with those of
    /// `cfg` (a reload). Requests being authenticated finish with the old
    /// policy; the next one uses the new one. Nothing else of `cfg` is
    /// taken: the keys, the issuer and the claim mapping need a restart.
    pub fn set_policy(&self, cfg: &AdminJwtConfig) {
        let mut next = Policy::from_config(cfg);
        // The verifier keeps the leeway it was built with.
        next.leeway_s = self.cfg.leeway_s;
        *self.policy.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(next);
    }

    fn policy(&self) -> Arc<Policy> {
        self.policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

impl AdminSso for JwtAdminSso {
    fn authenticate<'a>(&'a self, bearer: &'a str) -> SsoFuture<'a> {
        Box::pin(async move {
            if !looks_like_jwt(bearer) {
                return None;
            }
            Some(match self.verifier.verify_claims(bearer).await {
                Ok(token) => match self.policy().refusal(&token, now_secs()) {
                    Some(reason) => Err(format!("JWT: {reason}")),
                    None => map_claims(&self.cfg, &token.claims),
                },
                Err(e) => Err(format!("JWT: {e}")),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{KeyPair, SigningKey, PKCS_ED25519};
    use serde_json::{json, Value};
    use shield_admin::AdminRole;

    /// RFC 4648 base64url without padding (the binary has no base64
    /// dependency).
    fn b64url(bytes: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
            for i in 0..=chunk.len() {
                out.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
            }
        }
        out
    }

    struct Idp {
        key: KeyPair,
        _dir: tempfile::TempDir,
        cfg: AdminJwtConfig,
    }

    impl Idp {
        fn new(extra: &str) -> Self {
            let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let pem = dir.path().join("idp.pem");
            std::fs::write(&pem, key.public_key_pem()).unwrap();
            let cfg = serde_yaml::from_str(&format!(
                "issuer: https://sso.corp.local/realms/corp\n\
                 audience: [llm-shield-admin]\n\
                 public_keys: ['{}']\n\
                 algorithms: [EdDSA]\n\
                 id_claim: preferred_username\n\
                 role_claim: realm_access.roles\n\
                 roles: {{ admin: [shield-admin], operator: [shield-ops], auditor: [shield-audit] }}\n{extra}",
                pem.display()
            ))
            .unwrap();
            Self {
                key,
                _dir: dir,
                cfg,
            }
        }

        fn sign(&self, claims: Value) -> String {
            let msg = format!(
                "{}.{}",
                b64url(json!({"alg": "EdDSA", "typ": "JWT"}).to_string().as_bytes()),
                b64url(claims.to_string().as_bytes())
            );
            let sig = self.key.sign(msg.as_bytes()).unwrap();
            format!("{msg}.{}", b64url(&sig))
        }
    }

    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    fn claims(roles: Value) -> Value {
        json!({"iss": "https://sso.corp.local/realms/corp", "aud": "llm-shield-admin",
               "preferred_username": "kim", "exp": now() + 300, "nbf": now() - 5,
               "realm_access": {"roles": roles}})
    }

    #[test]
    fn b64url_matches_rfc4648() {
        for (plain, enc) in [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(b64url(plain.as_bytes()), enc);
        }
        assert_eq!(b64url(&[0xfb, 0xff]), "-_8");
    }

    #[tokio::test]
    async fn verified_tokens_become_administrators() {
        let idp = Idp::new("");
        let sso = from_config(&idp.cfg).unwrap();
        let a = sso
            .authenticate(&idp.sign(claims(json!(["shield-audit", "shield-ops"]))))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(a.id, "sso:kim");
        assert_eq!(a.role, AdminRole::Operator);
        assert!(a.expires_at.is_some());
        assert!(!a.mfa);
    }

    #[tokio::test]
    async fn refusals() {
        let idp = Idp::new("require_amr: [mfa]\n");
        let sso = from_config(&idp.cfg).unwrap();
        // Not a JWT: not one of its tokens.
        assert!(sso.authenticate("static-admin-token").await.is_none());
        let refused = |t: String| {
            let sso = sso.clone();
            async move { sso.authenticate(&t).await.unwrap().unwrap_err() }
        };
        // No amr.
        let err = refused(idp.sign(claims(json!(["shield-admin"])))).await;
        assert!(err.contains("require_amr"), "{err}");
        let mut c = claims(json!(["shield-admin"]));
        c["amr"] = json!(["pwd", "mfa"]);
        assert!(sso
            .authenticate(&idp.sign(c.clone()))
            .await
            .unwrap()
            .is_ok());
        // Expired, wrong audience, another key, no role.
        let mut expired = c.clone();
        expired["exp"] = json!(now() - 3600);
        let err = refused(idp.sign(expired)).await;
        assert!(err.contains("exp"), "{err}");
        let mut aud = c.clone();
        aud["aud"] = json!("other");
        let err = refused(idp.sign(aud)).await;
        assert!(err.contains("aud"), "{err}");
        let other = Idp::new("require_amr: [mfa]\n");
        let err = refused(other.sign(c.clone())).await;
        assert!(err.contains("signature"), "{err}");
        let mut no_role = c;
        no_role["realm_access"] = json!({"roles": ["employees"]});
        let err = refused(idp.sign(no_role)).await;
        assert!(err.contains("matches no role"), "{err}");
    }

    /// `admin.jwt.revoked` shuts out an administrator or one token although
    /// the identity provider's token verifies, and a reload changes the
    /// list without touching the keys.
    #[tokio::test]
    async fn revoked_administrators_and_tokens_are_refused() {
        let idp = Idp::new("revoked: [' lee ', 'jti:tok-7']\n");
        let sso = build(&idp.cfg).unwrap();
        let token = |user: &str, jti: Option<&str>| {
            let mut c = claims(json!(["shield-admin"]));
            c["preferred_username"] = json!(user);
            if let Some(j) = jti {
                c["jti"] = json!(j);
            }
            idp.sign(c)
        };
        let ok = |t: String| {
            let sso = sso.clone();
            async move { sso.authenticate(&t).await.unwrap() }
        };
        assert_eq!(ok(token("kim", None)).await.unwrap().id, "sso:kim");
        assert_eq!(ok(token("kim", Some("tok-8"))).await.unwrap().id, "sso:kim");
        // The listed administrator, with any token.
        for t in [token("lee", None), token("lee", Some("tok-1"))] {
            let err = ok(t).await.unwrap_err();
            assert!(
                err.contains("administrator is listed in admin.jwt.revoked"),
                "{err}"
            );
            assert!(!err.contains("lee"), "no claim value in the reason: {err}");
        }
        // The listed token, whoever holds it; a jti is not an id.
        let err = ok(token("kim", Some("tok-7"))).await.unwrap_err();
        assert!(err.contains("token (jti) is listed"), "{err}");
        assert!(ok(token("tok-7", None)).await.is_ok());
        assert!(ok(token("jti:tok-7", None)).await.is_ok());
        // Exact match only.
        assert!(ok(token("Lee", None)).await.is_ok());
        assert!(ok(token("lee2", None)).await.is_ok());

        // A reload: kim is shut out, lee and tok-7 are let in again.
        let mut next = idp.cfg.clone();
        next.revoked = vec!["kim".into()];
        sso.set_policy(&next);
        assert!(ok(token("kim", None)).await.is_err());
        assert!(ok(token("lee", Some("tok-7"))).await.is_ok());
        next.revoked.clear();
        sso.set_policy(&next);
        assert!(ok(token("kim", None)).await.is_ok());
    }

    /// `admin.jwt.max_age_s` caps a token's life from `iat`, whatever its
    /// `exp` says; a token without `iat` is refused when it is set.
    #[tokio::test]
    async fn tokens_older_than_max_age_are_refused() {
        let idp = Idp::new("max_age_s: 600\nleeway_s: 30\n");
        let sso = build(&idp.cfg).unwrap();
        let aged = |age: i64| {
            let mut c = claims(json!(["shield-admin"]));
            c["exp"] = json!(now() + 86_400);
            c["iat"] = json!(now() - age);
            idp.sign(c)
        };
        assert!(sso.authenticate(&aged(10)).await.unwrap().is_ok());
        assert!(sso.authenticate(&aged(600)).await.unwrap().is_ok());
        // Within the leeway.
        assert!(sso.authenticate(&aged(620)).await.unwrap().is_ok());
        let err = sso.authenticate(&aged(700)).await.unwrap().unwrap_err();
        assert!(err.contains("longer ago than admin.jwt.max_age_s"), "{err}");
        // No iat.
        let mut c = claims(json!(["shield-admin"]));
        c["exp"] = json!(now() + 86_400);
        let err = sso
            .authenticate(&idp.sign(c.clone()))
            .await
            .unwrap()
            .unwrap_err();
        assert!(err.contains("has no iat"), "{err}");
        // A reload lifts or tightens the limit.
        let mut next = idp.cfg.clone();
        next.max_age_s = None;
        sso.set_policy(&next);
        assert!(sso.authenticate(&idp.sign(c)).await.unwrap().is_ok());
        assert!(sso.authenticate(&aged(700)).await.unwrap().is_ok());
        next.max_age_s = Some(60);
        sso.set_policy(&next);
        assert!(sso.authenticate(&aged(200)).await.unwrap().is_err());
        // Without the setting nothing changes for tokens without iat.
        let plain = build(&Idp::new("").cfg);
        assert!(plain.is_ok());
    }

    #[test]
    fn missing_key_file_is_reported() {
        let mut idp = Idp::new("");
        idp.cfg.public_keys = vec!["/nonexistent/idp.pem".into()];
        let err = from_config(&idp.cfg).err().unwrap();
        assert!(err.starts_with("admin.jwt: "), "{err}");
        assert!(err.contains("/nonexistent/idp.pem"), "{err}");
    }
}
