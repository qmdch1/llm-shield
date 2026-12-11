//! API key authentication: SHA-256 hashes, constant-time comparison.

use axum::http::HeaderMap;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use shield_config::AuthConfig;
use shield_core::datetime::UtcDateTime;
use subtle::{ConditionallySelectable, ConstantTimeEq};

#[derive(Debug, Clone)]
pub struct KeyEntry {
    pub id: String,
    hash: [u8; 32],
    pub models: Vec<String>,
    pub enabled: bool,
    pub expires_at: Option<UtcDateTime>,
    /// Allowed tool names (`None` = any).
    pub allow_tools: Option<Vec<String>>,
    pub max_tokens_cap: Option<u64>,
    pub max_n: Option<u64>,
    /// Daily token quota override.
    pub daily_tokens: Option<u64>,
    /// Monthly (UTC calendar month) token quota override.
    pub monthly_tokens: Option<u64>,
    /// Parameters denied for this key on top of `inbound.params.deny`.
    pub deny: Vec<String>,
    /// Per-key cap on estimated input tokens (lowers the global one).
    pub max_input_tokens: Option<u64>,
    /// Per-key client system role policy (overrides the global one).
    pub client_system_role: Option<shield_config::SystemRolePolicy>,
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
    legacy_user_signature: bool,
}

/// Largest accepted |now - t| of a user signature, seconds.
pub const USER_SIGNATURE_MAX_SKEW_S: u64 = 300;

/// The signed string of a user signature: `"<t>.<key_id or ->.<user>"`.
pub fn user_signature_payload(t: i64, key_id: Option<&str>, user: &str) -> String {
    format!("{t}.{}.{user}", key_id.unwrap_or("-"))
}

/// Builds a `<signed_user_header>-Signature` value (for app servers and
/// tests): `t=<t>,v1=<hex HMAC-SHA256(secret, payload)>`.
pub fn sign_user(secret: &[u8], t: i64, key_id: Option<&str>, user: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(user_signature_payload(t, key_id, user).as_bytes());
    format!("t={t},v1={}", hex::encode(mac.finalize().into_bytes()))
}

/// A principal id (user or key id) is unambiguous inside principal strings
/// (`user:<key>:<user>`, `key:<k>|user:<u>`, block targets): non-empty, at
/// most 128 chars, no `:`, `|`, whitespace at the ends or control chars.
pub fn valid_principal_id(s: &str) -> bool {
    !s.is_empty()
        && s.chars().count() <= 128
        && s.trim() == s
        && !s.chars().any(|c| c == ':' || c == '|' || c.is_control())
}

/// Longest principal id, in characters.
const MAX_PRINCIPAL_CHARS: usize = 128;
/// Hex digits of the digest that stands in for the cut tail of a long id.
const PRINCIPAL_DIGEST_HEX: usize = 16;

/// Escapes an identity that came from a verified source we do not control
/// (JWT claim, certificate SAN) so it is a valid principal id: `%`, `:`,
/// `|` and control chars are percent-encoded. An escaped id longer than
/// 128 chars keeps its first 110 chars followed by `%~` and 16 hex digits
/// of the SHA-256 of the whole escaped id, so identities that share a long
/// prefix stay distinct principals (blocks, rate limits, quotas, stored
/// responses). `%~` never occurs in an id that was not cut (every `%` of
/// the escaped form starts a `%XX` triple), so no short identity can spell
/// a long one's principal.
pub fn escape_principal_id(s: &str) -> String {
    let mut out = String::new();
    for c in s.trim().chars() {
        if c == '%' || c == ':' || c == '|' || c.is_control() {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{b:02X}"));
            }
        } else {
            out.push(c);
        }
    }
    if out.chars().count() <= MAX_PRINCIPAL_CHARS {
        return out;
    }
    let digest = hex::encode(Sha256::digest(out.as_bytes()));
    let keep = MAX_PRINCIPAL_CHARS - 2 - PRINCIPAL_DIGEST_HEX;
    let mut cut: String = out.chars().take(keep).collect();
    cut.push_str("%~");
    cut.push_str(&digest[..PRINCIPAL_DIGEST_HEX]);
    cut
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
                    monthly_tokens: k.monthly_tokens,
                    deny: k.deny.clone(),
                    max_input_tokens: k.max_input_tokens,
                    client_system_role: k.client_system_role,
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
            legacy_user_signature: cfg.legacy_user_signature,
        }
    }

    pub fn key(&self, idx: usize) -> &KeyEntry {
        &self.keys[idx]
    }

    /// Index of an enabled, unexpired key by id (JWT key policy).
    pub fn usable_key(&self, id: &str) -> Option<usize> {
        let idx = self.keys.iter().position(|k| k.id == id)?;
        let k = &self.keys[idx];
        (k.enabled && k.expires_at.is_none_or(|t| t > UtcDateTime::now())).then_some(idx)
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
                let expired = k.expires_at.is_some_and(|t| t <= UtcDateTime::now());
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

    /// Verifies the end-user signature header
    /// `t=<unix>,v1=<hex HMAC-SHA256(secret, "<t>.<key_id or ->.<user>")>`
    /// at `now` (unix seconds). The timestamp must be within
    /// [`USER_SIGNATURE_MAX_SKEW_S`] of `now`. With `legacy_user_signature`
    /// a bare `hex(HMAC-SHA256(secret, user))` is also accepted. Returns
    /// `None` if no secret is configured.
    pub fn verify_user_signature(
        &self,
        user: &str,
        key_id: Option<&str>,
        header: &str,
        now: i64,
    ) -> Option<bool> {
        let secret = self.user_secret.as_ref()?;
        let header = header.trim();
        let mut t = None;
        let mut sigs = Vec::new();
        let mut structured = false;
        for part in header.split(',') {
            let Some((k, v)) = part.trim().split_once('=') else {
                continue;
            };
            structured = true;
            match k.trim() {
                "t" => t = v.trim().parse::<i64>().ok(),
                "v1" => sigs.push(v.trim()),
                _ => {}
            }
        }
        if !structured {
            if !self.legacy_user_signature {
                return Some(false);
            }
            let Ok(sig) = hex::decode(header) else {
                return Some(false);
            };
            let mut mac = Hmac::<Sha256>::new_from_slice(secret).ok()?;
            mac.update(user.as_bytes());
            return Some(mac.verify_slice(&sig).is_ok());
        }
        let Some(t) = t else { return Some(false) };
        if now.abs_diff(t) > USER_SIGNATURE_MAX_SKEW_S {
            return Some(false);
        }
        let mut ok = false;
        for sig in sigs {
            let Ok(sig) = hex::decode(sig) else { continue };
            let mut mac = Hmac::<Sha256>::new_from_slice(secret).ok()?;
            mac.update(user_signature_payload(t, key_id, user).as_bytes());
            ok |= mac.verify_slice(&sig).is_ok();
        }
        Some(ok)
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
                    monthly_tokens: None,
                    deny: Vec::new(),
                    max_input_tokens: None,
                    client_system_role: None,
                    allowed_ips: Vec::new(),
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
                    monthly_tokens: None,
                    deny: Vec::new(),
                    max_input_tokens: None,
                    client_system_role: None,
                    allowed_ips: Vec::new(),
                },
            ],
            signed_user_secret: Some("s".into()),
            legacy_user_signature: false,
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
            monthly_tokens: None,
            deny: Vec::new(),
            max_input_tokens: None,
            client_system_role: None,
            allowed_ips: Vec::new(),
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
        let now = 1_700_000_000;
        let sig = sign_user(b"s", now, Some("a"), "kim");
        assert_eq!(
            a.verify_user_signature("kim", Some("a"), &sig, now),
            Some(true)
        );
        assert_eq!(
            a.verify_user_signature("kim", Some("a"), &sig, now + 300),
            Some(true)
        );
        // Bound to user, key and time.
        assert_eq!(
            a.verify_user_signature("lee", Some("a"), &sig, now),
            Some(false)
        );
        assert_eq!(
            a.verify_user_signature("kim", Some("b"), &sig, now),
            Some(false)
        );
        assert_eq!(a.verify_user_signature("kim", None, &sig, now), Some(false));
        assert_eq!(
            a.verify_user_signature("kim", Some("a"), &sig, now + 301),
            Some(false),
            "stale signature"
        );
        assert_eq!(
            a.verify_user_signature("kim", Some("a"), &sig.replace("t=", "t=1"), now),
            Some(false)
        );
        let anon = sign_user(b"s", now, None, "kim");
        assert_eq!(a.verify_user_signature("kim", None, &anon, now), Some(true));
        assert_eq!(
            a.verify_user_signature("kim", None, "garbage", now),
            Some(false)
        );
    }

    #[test]
    fn legacy_user_signature_only_when_enabled() {
        let mut mac = Hmac::<Sha256>::new_from_slice(b"s").unwrap();
        mac.update(b"kim");
        let legacy = hex::encode(mac.finalize().into_bytes());
        let a = auth();
        assert_eq!(
            a.verify_user_signature("kim", None, &legacy, 0),
            Some(false)
        );
        let mut cfg = AuthConfig {
            signed_user_secret: Some("s".into()),
            ..AuthConfig::default()
        };
        cfg.legacy_user_signature = true;
        let a = Authenticator::from_config(&cfg);
        assert_eq!(a.verify_user_signature("kim", None, &legacy, 0), Some(true));
        assert_eq!(
            a.verify_user_signature("lee", None, &legacy, 0),
            Some(false)
        );
        let none = Authenticator::from_config(&AuthConfig::default());
        assert_eq!(none.verify_user_signature("kim", None, &legacy, 0), None);
    }

    #[test]
    fn principal_ids() {
        assert!(valid_principal_id("kim"));
        assert!(valid_principal_id("user@corp.example"));
        for bad in ["", "a:b", "a|b", "a\nb", " a", &"x".repeat(129)] {
            assert!(!valid_principal_id(bad), "{bad:?}");
        }
        assert_eq!(escape_principal_id("spiffe://a|b%"), "spiffe%3A//a%7Cb%25");
        assert!(valid_principal_id(&escape_principal_id("a:b\u{7}|c")));
    }

    /// Two verified identities (JWT claims up to 256 bytes, certificate
    /// SANs) that only differ after 128 escaped characters must not become
    /// the same principal: they would share blocks, rate limits, quotas and
    /// stored responses (`tenant::principal`).
    #[test]
    fn long_identities_stay_distinct() {
        let prefix = format!("spiffe://cluster.local/ns/payments/sa/{}", "w".repeat(120));
        let a = escape_principal_id(&format!("{prefix}-alpha"));
        let b = escape_principal_id(&format!("{prefix}-beta"));
        assert_ne!(a, b, "identities collide after truncation");
        for id in [&a, &b] {
            assert!(valid_principal_id(id), "{id}");
            assert_eq!(id.chars().count(), 128);
        }
        // Deterministic, and identities that fit are unchanged.
        assert_eq!(a, escape_principal_id(&format!("{prefix}-alpha")));
        // An identity that spells a long one's principal does not get it.
        assert_ne!(escape_principal_id(&a), a);
        let short = "x".repeat(128);
        assert_eq!(escape_principal_id(&short), short);
        // A cut that lands on whitespace still yields a valid id.
        let spaced = format!("{} {}", "a".repeat(127), "b".repeat(50));
        assert!(valid_principal_id(&escape_principal_id(&spaced)));
        // Multi-byte characters count as characters.
        let wide = "가".repeat(200);
        let w = escape_principal_id(&wide);
        assert!(valid_principal_id(&w));
        assert_ne!(w, escape_principal_id(&format!("{}나", "가".repeat(199))));
    }
}
