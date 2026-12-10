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
//! Wiring (main): `AdminState::with_sso(admin_sso::from_config(jwt)?)`
//! when `admin.jwt` is set; on a reload that changes `admin.jwt`,
//! `AdminAccessHandle::set_sso(Some(from_config(..)?))` (or `None`).

use std::sync::Arc;

use shield_admin::sso::{map_claims, SsoFuture};
use shield_admin::AdminSso;
use shield_config::AdminJwtConfig;
use shield_proxy::jwt::{looks_like_jwt, JwtVerifier};

/// JWT single sign-on (`admin.jwt`).
pub struct JwtAdminSso {
    cfg: AdminJwtConfig,
    verifier: JwtVerifier,
}

/// The authenticator for `admin.jwt`: reads the PEM keys now (or prepares
/// the JWKS cache; keys are fetched on first use). The error names the
/// file or URL problem.
pub fn from_config(cfg: &AdminJwtConfig) -> Result<Arc<dyn AdminSso>, String> {
    let verifier =
        JwtVerifier::new(&cfg.verifier_config()).map_err(|e| format!("admin.jwt: {e}"))?;
    Ok(Arc::new(JwtAdminSso {
        cfg: cfg.clone(),
        verifier,
    }))
}

impl AdminSso for JwtAdminSso {
    fn authenticate<'a>(&'a self, bearer: &'a str) -> SsoFuture<'a> {
        Box::pin(async move {
            if !looks_like_jwt(bearer) {
                return None;
            }
            Some(match self.verifier.verify_claims(bearer).await {
                Ok(token) => map_claims(&self.cfg, &token.claims),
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

    #[test]
    fn missing_key_file_is_reported() {
        let mut idp = Idp::new("");
        idp.cfg.public_keys = vec!["/nonexistent/idp.pem".into()];
        let err = from_config(&idp.cfg).err().unwrap();
        assert!(err.starts_with("admin.jwt: "), "{err}");
        assert!(err.contains("/nonexistent/idp.pem"), "{err}");
    }
}
