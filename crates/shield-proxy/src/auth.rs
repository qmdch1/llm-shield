//! API key authentication: SHA-256 hashes, constant-time comparison.

use axum::http::HeaderMap;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use shield_config::AuthConfig;
use subtle::{ConditionallySelectable, ConstantTimeEq};

#[derive(Debug, Clone)]
pub struct KeyEntry {
    pub id: String,
    hash: [u8; 32],
    pub models: Vec<String>,
    pub enabled: bool,
    pub expires_at: Option<DateTime<Utc>>,
    /// Allowed tool names (`None` = any).
    pub allow_tools: Option<Vec<String>>,
    pub max_tokens_cap: Option<u64>,
    pub max_n: Option<u64>,
    /// Daily token quota override.
    pub daily_tokens: Option<u64>,
}

impl KeyEntry {
    pub fn allows_tool(&self, name: &str) -> bool {
        self.allow_tools
            .as_ref()
            .is_none_or(|list| list.iter().any(|t| t == name))
    }

    pub fn allows_model(&self, model: &str) -> bool {
        self.models.iter().any(|m| m == "*" || m == model)
    }

    pub fn allows_all_models(&self) -> bool {
        self.models.iter().any(|m| m == "*")
    }
}

#[derive(Debug, Clone)]
pub struct Authenticator {
    required: bool,
    keys: Vec<KeyEntry>,
    user_secret: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    Ok(usize),
    /// Auth not required and no key presented.
    Anonymous,
    Failed,
}

impl Authenticator {
    pub fn from_config(cfg: &AuthConfig) -> Self {
        let keys = cfg
            .keys
            .iter()
            .filter_map(|k| {
                let hex_hash = k.sha256.as_ref()?;
                let bytes = hex::decode(hex_hash).ok()?;
                let hash: [u8; 32] = bytes.try_into().ok()?;
                Some(KeyEntry {
                    id: k.id.clone(),
                    hash,
                    models: k.models.clone(),
                    enabled: k.enabled,
                    expires_at: k.expires_at,
                    allow_tools: k.allow_tools.clone(),
                    max_tokens_cap: k.max_tokens_cap,
                    max_n: k.max_n,
                    daily_tokens: k.daily_tokens,
                })
            })
            .collect();
        Self {
            required: cfg.required,
            keys,
            user_secret: cfg
                .signed_user_secret
                .as_ref()
                .map(|s| s.as_bytes().to_vec()),
        }
    }

    pub fn key(&self, idx: usize) -> &KeyEntry {
        &self.keys[idx]
    }

    /// Index of an enabled, unexpired key by id (JWT key policy).
    pub fn usable_key(&self, id: &str) -> Option<usize> {
        let idx = self.keys.iter().position(|k| k.id == id)?;
        let k = &self.keys[idx];
        (k.enabled && k.expires_at.is_none_or(|t| t > Utc::now())).then_some(idx)
    }

    /// The bearer token of the request, if any.
    pub fn bearer(headers: &HeaderMap) -> Option<&str> {
        headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| {
                let (scheme, rest) = v.split_once(' ')?;
                scheme.eq_ignore_ascii_case("bearer").then(|| rest.trim())
            })
            .filter(|t| !t.is_empty())
    }

    /// Extracts `Authorization: Bearer <key>` and verifies it. A present
    /// but invalid (or non-Bearer) `Authorization` header always fails,
    /// whatever `auth.required` says: only a request without credentials
    /// can be anonymous, so a bad key never falls back to keyless access
    /// that skips per-key RBAC (ING-4).
    pub fn authenticate(&self, headers: &HeaderMap) -> AuthOutcome {
        let Some(token) = Self::bearer(headers) else {
            return if self.required || headers.contains_key(axum::http::header::AUTHORIZATION) {
                AuthOutcome::Failed
            } else {
                AuthOutcome::Anonymous
            };
        };
        match self.lookup(token) {
            Some(idx) => {
                let k = &self.keys[idx];
                let expired = k.expires_at.is_some_and(|t| t <= Utc::now());
                if k.enabled && !expired {
                    AuthOutcome::Ok(idx)
                } else {
                    AuthOutcome::Failed
                }
            }
            None => AuthOutcome::Failed,
        }
    }

    /// Constant-time lookup over all keys (no early exit).
    fn lookup(&self, token: &str) -> Option<usize> {
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut found = u64::MAX;
        for (i, k) in self.keys.iter().enumerate() {
            let eq = k.hash.ct_eq(&digest);
            found.conditional_assign(&(i as u64), eq);
        }
        (found != u64::MAX).then_some(found as usize)
    }

    /// Verifies `<header>-Signature: hex(HMAC_SHA256(secret, user))`.
    /// Returns `None` if no secret is configured.
    pub fn verify_user_signature(&self, user: &str, signature_hex: &str) -> Option<bool> {
        let secret = self.user_secret.as_ref()?;
        let Ok(sig) = hex::decode(signature_hex.trim()) else {
            return Some(false);
        };
        let mut mac = Hmac::<Sha256>::new_from_slice(secret).ok()?;
        mac.update(user.as_bytes());
        Some(mac.verify_slice(&sig).is_ok())
    }

    pub fn has_user_secret(&self) -> bool {
        self.user_secret.is_some()
    }
}

/// Hex SHA-256 of an API key, as stored in config.
pub fn hash_key(key: &str) -> String {
    hex::encode(Sha256::digest(key.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use shield_config::ApiKeyConfig;

    fn auth() -> Authenticator {
        Authenticator::from_config(&AuthConfig {
            required: true,
            keys: vec![
                ApiKeyConfig {
                    id: "a".into(),
                    sha256: Some(hash_key("ka")),
                    key: None,
                    models: vec!["*".into()],
                    enabled: true,
                    expires_at: None,
                    allow_tools: None,
                    max_tokens_cap: None,
                    max_n: None,
                    daily_tokens: None,
                },
                ApiKeyConfig {
                    id: "b".into(),
                    sha256: Some(hash_key("kb")),
                    key: None,
                    models: vec!["m".into()],
                    enabled: false,
                    expires_at: None,
                    allow_tools: None,
                    max_tokens_cap: None,
                    max_n: None,
                    daily_tokens: None,
                },
            ],
            signed_user_secret: Some("s".into()),
            jwt: None,
        })
    }

    fn hdr(v: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("authorization", v.parse().unwrap());
        h
    }

    #[test]
    fn auth_cases() {
        let a = auth();
        assert_eq!(a.authenticate(&hdr("Bearer ka")), AuthOutcome::Ok(0));
        assert_eq!(a.authenticate(&hdr("bearer ka")), AuthOutcome::Ok(0));
        assert_eq!(a.authenticate(&hdr("Bearer kb")), AuthOutcome::Failed);
        assert_eq!(a.authenticate(&hdr("Bearer nope")), AuthOutcome::Failed);
        assert_eq!(a.authenticate(&hdr("Basic ka")), AuthOutcome::Failed);
        assert_eq!(a.authenticate(&HeaderMap::new()), AuthOutcome::Failed);
    }

    /// ING-4: with `required: false`, a bad or non-Bearer credential must
    /// not degrade to anonymous access.
    #[test]
    fn optional_auth_rejects_bad_credentials() {
        let mut cfg = AuthConfig {
            required: false,
            ..AuthConfig::default()
        };
        cfg.keys.push(ApiKeyConfig {
            id: "a".into(),
            sha256: Some(hash_key("ka")),
            key: None,
            models: vec!["m".into()],
            enabled: true,
            expires_at: None,
            allow_tools: None,
            max_tokens_cap: None,
            max_n: None,
            daily_tokens: None,
        });
        let a = Authenticator::from_config(&cfg);
        assert_eq!(a.authenticate(&HeaderMap::new()), AuthOutcome::Anonymous);
        assert_eq!(a.authenticate(&hdr("Bearer ka")), AuthOutcome::Ok(0));
        assert_eq!(a.authenticate(&hdr("Basic ka")), AuthOutcome::Failed);
        assert_eq!(a.authenticate(&hdr("Basic x")), AuthOutcome::Failed);
        assert_eq!(a.authenticate(&hdr("Bearer nope")), AuthOutcome::Failed);
        assert_eq!(a.authenticate(&hdr("Bearer")), AuthOutcome::Failed);
    }

    #[test]
    fn user_signature() {
        let a = auth();
        let mut mac = Hmac::<Sha256>::new_from_slice(b"s").unwrap();
        mac.update(b"kim");
        let sig = hex::encode(mac.finalize().into_bytes());
        assert_eq!(a.verify_user_signature("kim", &sig), Some(true));
        assert_eq!(a.verify_user_signature("lee", &sig), Some(false));
    }
}
