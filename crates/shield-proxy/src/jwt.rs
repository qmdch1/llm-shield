//! JWT bearer token verification (D13) on `ring`.
//!
//! Only compact JWS with asymmetric algorithms is accepted (`RS*`, `PS*`,
//! `ES256`, `ES384`, `EdDSA`); `none`, HMAC and any algorithm not listed in
//! `auth.jwt.algorithms` are rejected before a key is looked at, and the key
//! type must match the algorithm (no RSA/HMAC key confusion). Header and
//! claims are parsed with the strict JSON parser (duplicate keys rejected)
//! and claims are type checked: `exp` (required) and `nbf` must be numbers,
//! `iss` a string equal to the configured issuer, `aud` a string or array of
//! strings containing an accepted audience, the user claim a string.
//! `jku` / `x5u` / `jwk` headers are never followed; `crit` is rejected.
//!
//! Keys come from PEM files (SPKI) or a JWKS URL cached for
//! `jwks_refresh_s`; an unknown `kid` triggers an early refresh at most
//! every [`MIN_REFETCH`].

use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use futures::StreamExt;
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey, VerificationAlgorithm};
use serde_json::{Map, Value};
use shield_config::{JwtAlgorithm, JwtConfig};
use x509_parser::oid_registry::{
    OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_NIST_EC_P384, OID_PKCS1_RSAENCRYPTION,
    OID_SIG_ED25519,
};
use x509_parser::prelude::FromDer;
use x509_parser::x509::SubjectPublicKeyInfo;

/// Longest accepted token.
const MAX_TOKEN_BYTES: usize = 8 * 1024;
/// Earliest JWKS refetch after the previous attempt (unknown `kid`).
const MIN_REFETCH: Duration = Duration::from_secs(30);
const JWKS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_JWKS_BYTES: usize = 256 * 1024;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum JwtError {
    #[error("malformed token")]
    Malformed,
    #[error("algorithm not allowed")]
    Algorithm,
    #[error("no matching key")]
    NoKey,
    #[error("invalid signature")]
    Signature,
    #[error("invalid claims: {0}")]
    Claims(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    Rsa,
    P256,
    P384,
    Ed25519,
}

#[derive(Debug, Clone)]
enum KeyMaterial {
    /// PKCS#1 `RSAPublicKey` DER (from SPKI).
    RsaDer(Vec<u8>),
    /// Big-endian modulus / exponent (from JWK).
    RsaParts { n: Vec<u8>, e: Vec<u8> },
    /// Uncompressed EC point or raw Ed25519 key.
    Raw(Vec<u8>),
}

#[derive(Debug, Clone)]
struct PublicKey {
    kid: Option<String>,
    /// JWK `alg`, when present the token must use it.
    alg: Option<String>,
    kind: KeyKind,
    material: KeyMaterial,
}

fn alg_from_name(name: &str) -> Option<JwtAlgorithm> {
    Some(match name {
        "RS256" => JwtAlgorithm::RS256,
        "RS384" => JwtAlgorithm::RS384,
        "RS512" => JwtAlgorithm::RS512,
        "PS256" => JwtAlgorithm::PS256,
        "PS384" => JwtAlgorithm::PS384,
        "PS512" => JwtAlgorithm::PS512,
        "ES256" => JwtAlgorithm::ES256,
        "ES384" => JwtAlgorithm::ES384,
        "EdDSA" => JwtAlgorithm::EdDSA,
        _ => return None,
    })
}

fn kind_of(alg: JwtAlgorithm) -> KeyKind {
    match alg {
        JwtAlgorithm::RS256
        | JwtAlgorithm::RS384
        | JwtAlgorithm::RS512
        | JwtAlgorithm::PS256
        | JwtAlgorithm::PS384
        | JwtAlgorithm::PS512 => KeyKind::Rsa,
        JwtAlgorithm::ES256 => KeyKind::P256,
        JwtAlgorithm::ES384 => KeyKind::P384,
        JwtAlgorithm::EdDSA => KeyKind::Ed25519,
    }
}

fn ring_alg(alg: JwtAlgorithm) -> &'static dyn VerificationAlgorithm {
    match alg {
        JwtAlgorithm::RS256 => &signature::RSA_PKCS1_2048_8192_SHA256,
        JwtAlgorithm::RS384 => &signature::RSA_PKCS1_2048_8192_SHA384,
        JwtAlgorithm::RS512 => &signature::RSA_PKCS1_2048_8192_SHA512,
        JwtAlgorithm::PS256 => &signature::RSA_PSS_2048_8192_SHA256,
        JwtAlgorithm::PS384 => &signature::RSA_PSS_2048_8192_SHA384,
        JwtAlgorithm::PS512 => &signature::RSA_PSS_2048_8192_SHA512,
        JwtAlgorithm::ES256 => &signature::ECDSA_P256_SHA256_FIXED,
        JwtAlgorithm::ES384 => &signature::ECDSA_P384_SHA384_FIXED,
        JwtAlgorithm::EdDSA => &signature::ED25519,
    }
}

fn rsa_params(alg: JwtAlgorithm) -> &'static signature::RsaParameters {
    match alg {
        JwtAlgorithm::RS384 => &signature::RSA_PKCS1_2048_8192_SHA384,
        JwtAlgorithm::RS512 => &signature::RSA_PKCS1_2048_8192_SHA512,
        JwtAlgorithm::PS256 => &signature::RSA_PSS_2048_8192_SHA256,
        JwtAlgorithm::PS384 => &signature::RSA_PSS_2048_8192_SHA384,
        JwtAlgorithm::PS512 => &signature::RSA_PSS_2048_8192_SHA512,
        _ => &signature::RSA_PKCS1_2048_8192_SHA256,
    }
}

impl PublicKey {
    fn verify(&self, alg: JwtAlgorithm, msg: &[u8], sig: &[u8]) -> bool {
        if self.kind != kind_of(alg) || self.alg.as_deref().is_some_and(|a| a != alg.name()) {
            return false;
        }
        match &self.material {
            KeyMaterial::RsaParts { n, e } => RsaPublicKeyComponents { n, e }
                .verify(rsa_params(alg), msg, sig)
                .is_ok(),
            KeyMaterial::RsaDer(der) | KeyMaterial::Raw(der) => {
                UnparsedPublicKey::new(ring_alg(alg), der)
                    .verify(msg, sig)
                    .is_ok()
            }
        }
    }

    /// SPKI DER (`-----BEGIN PUBLIC KEY-----`).
    fn from_spki(der: &[u8]) -> Result<Self, String> {
        let (_, spki) =
            SubjectPublicKeyInfo::from_der(der).map_err(|e| format!("invalid SPKI: {e}"))?;
        let oid = &spki.algorithm.algorithm;
        let data = spki.subject_public_key.data.to_vec();
        let kind = if *oid == OID_PKCS1_RSAENCRYPTION {
            return Ok(Self {
                kid: None,
                alg: None,
                kind: KeyKind::Rsa,
                material: KeyMaterial::RsaDer(data),
            });
        } else if *oid == OID_SIG_ED25519 {
            KeyKind::Ed25519
        } else if *oid == OID_KEY_TYPE_EC_PUBLIC_KEY {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok());
            match curve {
                Some(c) if c == OID_EC_P256 => KeyKind::P256,
                Some(c) if c == OID_NIST_EC_P384 => KeyKind::P384,
                _ => return Err("unsupported EC curve".into()),
            }
        } else {
            return Err(format!("unsupported key algorithm {oid}"));
        };
        Ok(Self {
            kid: None,
            alg: None,
            kind,
            material: KeyMaterial::Raw(data),
        })
    }

    /// One JWK; `None` for unsupported or non-signature keys.
    fn from_jwk(jwk: &Map<String, Value>) -> Option<Self> {
        let s = |k: &str| jwk.get(k).and_then(Value::as_str);
        let b = |k: &str| s(k).and_then(|v| URL_SAFE_NO_PAD.decode(v).ok());
        if s("use").is_some_and(|u| u != "sig") {
            return None;
        }
        let (kind, material) = match (s("kty")?, s("crv")) {
            ("RSA", _) => (
                KeyKind::Rsa,
                KeyMaterial::RsaParts {
                    n: b("n")?,
                    e: b("e")?,
                },
            ),
            ("EC", Some(crv @ ("P-256" | "P-384"))) => {
                let (x, y) = (b("x")?, b("y")?);
                let (kind, len) = if crv == "P-256" {
                    (KeyKind::P256, 32)
                } else {
                    (KeyKind::P384, 48)
                };
                if x.len() != len || y.len() != len {
                    return None;
                }
                let mut point = Vec::with_capacity(1 + 2 * len);
                point.push(0x04);
                point.extend_from_slice(&x);
                point.extend_from_slice(&y);
                (kind, KeyMaterial::Raw(point))
            }
            ("OKP", Some("Ed25519")) => (KeyKind::Ed25519, KeyMaterial::Raw(b("x")?)),
            _ => return None,
        };
        Some(Self {
            kid: s("kid").map(str::to_string),
            alg: s("alg").map(str::to_string),
            kind,
            material,
        })
    }
}

/// Parses a JWKS document (`{"keys": [...]}`).
fn parse_jwks(bytes: &[u8]) -> Result<Vec<PublicKey>, String> {
    let v = crate::strict_json::parse(bytes, 16).map_err(|e| e.to_string())?;
    let keys = v
        .get("keys")
        .and_then(Value::as_array)
        .ok_or("missing keys")?;
    Ok(keys
        .iter()
        .filter_map(Value::as_object)
        .filter_map(PublicKey::from_jwk)
        .collect())
}

struct JwksCache {
    url: String,
    refresh: Duration,
    client: reqwest::Client,
    state: tokio::sync::Mutex<JwksState>,
}

#[derive(Default)]
struct JwksState {
    keys: Arc<Vec<PublicKey>>,
    fetched_at: Option<Instant>,
    attempted_at: Option<Instant>,
}

impl JwksCache {
    /// Current keys; refreshes when stale or when `kid` is unknown.
    async fn keys(&self, kid: Option<&str>) -> Arc<Vec<PublicKey>> {
        let mut st = self.state.lock().await;
        let stale = st.fetched_at.is_none_or(|t| t.elapsed() >= self.refresh);
        let unknown = kid.is_some_and(|k| !st.keys.iter().any(|p| p.kid.as_deref() == Some(k)));
        let may_retry = st.attempted_at.is_none_or(|t| t.elapsed() >= MIN_REFETCH);
        if (stale || unknown) && may_retry {
            st.attempted_at = Some(Instant::now());
            match self.fetch().await {
                Ok(keys) => {
                    st.keys = Arc::new(keys);
                    st.fetched_at = Some(Instant::now());
                }
                // Keep serving the previous keys.
                Err(e) => tracing::warn!(url = %self.url, error = %e, "JWKS fetch failed"),
            }
        }
        st.keys.clone()
    }

    async fn fetch(&self) -> Result<Vec<PublicKey>, String> {
        let resp = self
            .client
            .get(&self.url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("status {}", resp.status()));
        }
        let mut buf = Vec::new();
        let mut body = resp.bytes_stream();
        while let Some(chunk) = body.next().await {
            let chunk = chunk.map_err(|e| e.to_string())?;
            if buf.len() + chunk.len() > MAX_JWKS_BYTES {
                return Err("JWKS too large".into());
            }
            buf.extend_from_slice(&chunk);
        }
        parse_jwks(&buf)
    }
}

enum KeySource {
    Static(Arc<Vec<PublicKey>>),
    Jwks(JwksCache),
}

/// Verifies JWT bearer tokens for `auth.jwt`.
pub struct JwtVerifier {
    cfg: JwtConfig,
    keys: KeySource,
}

/// True if `token` has the shape of a compact JWS (`h.p.s`, header JSON).
pub fn looks_like_jwt(token: &str) -> bool {
    token.starts_with("eyJ") && token.bytes().filter(|&b| b == b'.').count() == 2
}

fn b64(part: &str) -> Result<Vec<u8>, JwtError> {
    URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|_| JwtError::Malformed)
}

fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

impl JwtVerifier {
    /// Loads static keys (PEM files) or prepares the JWKS cache.
    pub fn new(cfg: &JwtConfig) -> Result<Self, String> {
        let keys = match &cfg.jwks_url {
            Some(url) => KeySource::Jwks(JwksCache {
                url: url.clone(),
                refresh: Duration::from_secs(cfg.jwks_refresh_s),
                client: reqwest::Client::builder()
                    .timeout(JWKS_TIMEOUT)
                    .redirect(reqwest::redirect::Policy::none())
                    .no_proxy()
                    .build()
                    .map_err(|e| e.to_string())?,
                state: Default::default(),
            }),
            None => {
                use rustls::pki_types::pem::{PemObject, SectionKind};
                let mut keys = Vec::new();
                for path in &cfg.public_keys {
                    let pem =
                        std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
                    let mut found = false;
                    for item in <(SectionKind, Vec<u8>)>::pem_slice_iter(&pem) {
                        let (kind, der) = item.map_err(|e| format!("{}: {e}", path.display()))?;
                        if kind == SectionKind::PublicKey {
                            keys.push(
                                PublicKey::from_spki(&der)
                                    .map_err(|e| format!("{}: {e}", path.display()))?,
                            );
                            found = true;
                        }
                    }
                    if !found {
                        return Err(format!("{}: no PUBLIC KEY block", path.display()));
                    }
                }
                KeySource::Static(Arc::new(keys))
            }
        };
        Ok(Self {
            cfg: cfg.clone(),
            keys,
        })
    }

    /// Verifies `token`; returns the user claim.
    pub async fn verify(&self, token: &str) -> Result<String, JwtError> {
        self.verify_at(token, now_secs()).await
    }

    async fn verify_at(&self, token: &str, now: f64) -> Result<String, JwtError> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err(JwtError::Malformed);
        }
        let mut parts = token.split('.');
        let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(JwtError::Malformed);
        };
        let header = crate::strict_json::parse(&b64(h)?, 4).map_err(|_| JwtError::Malformed)?;
        let header = header.as_object().ok_or(JwtError::Malformed)?;
        if header.contains_key("crit") {
            return Err(JwtError::Malformed);
        }
        let alg = header
            .get("alg")
            .and_then(Value::as_str)
            .and_then(alg_from_name)
            .filter(|a| self.cfg.algorithms.contains(a))
            .ok_or(JwtError::Algorithm)?;
        let kid = match header.get("kid") {
            None => None,
            Some(Value::String(k)) => Some(k.as_str()),
            Some(_) => return Err(JwtError::Malformed),
        };
        let sig = b64(s)?;
        let signed = &token.as_bytes()[..h.len() + 1 + p.len()];

        let keys = match &self.keys {
            KeySource::Static(k) => k.clone(),
            KeySource::Jwks(c) => c.keys(kid).await,
        };
        let candidates: Vec<&PublicKey> = keys
            .iter()
            .filter(|k| k.kind == kind_of(alg))
            .filter(|k| match (kid, &k.kid) {
                (Some(want), Some(have)) => want == have,
                _ => true,
            })
            .collect();
        if candidates.is_empty() {
            return Err(JwtError::NoKey);
        }
        if !candidates.iter().any(|k| k.verify(alg, signed, &sig)) {
            return Err(JwtError::Signature);
        }

        let claims = crate::strict_json::parse(&b64(p)?, 16).map_err(|_| JwtError::Malformed)?;
        let claims = claims.as_object().ok_or(JwtError::Malformed)?;
        self.check_claims(claims, now)
    }

    fn check_claims(&self, c: &Map<String, Value>, now: f64) -> Result<String, JwtError> {
        let leeway = self.cfg.leeway_s as f64;
        let num = |k: &'static str| match c.get(k) {
            None => Ok(None),
            Some(Value::Number(n)) => n.as_f64().map(Some).ok_or(JwtError::Claims(k)),
            Some(_) => Err(JwtError::Claims(k)),
        };
        let exp = num("exp")?.ok_or(JwtError::Claims("exp"))?;
        if now > exp + leeway {
            return Err(JwtError::Claims("exp"));
        }
        if num("nbf")?.is_some_and(|nbf| now + leeway < nbf) {
            return Err(JwtError::Claims("nbf"));
        }
        num("iat")?;
        match c.get("iss") {
            Some(Value::String(iss)) if *iss == self.cfg.issuer => {}
            _ => return Err(JwtError::Claims("iss")),
        }
        let accepted = |a: &str| self.cfg.audience.iter().any(|x| x == a);
        let aud_ok = match c.get("aud") {
            Some(Value::String(a)) => accepted(a),
            Some(Value::Array(list)) => {
                list.iter().all(Value::is_string)
                    && list.iter().filter_map(Value::as_str).any(accepted)
            }
            _ => false,
        };
        if !aud_ok {
            return Err(JwtError::Claims("aud"));
        }
        match c.get(&self.cfg.user_claim) {
            Some(Value::String(u)) if !u.trim().is_empty() && u.len() <= 256 => Ok(u.clone()),
            _ => Err(JwtError::Claims("user")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    use serde_json::json;

    fn cfg() -> JwtConfig {
        JwtConfig {
            issuer: "https://idp.example".into(),
            audience: vec!["shield".into()],
            jwks_url: None,
            public_keys: Vec::new(),
            algorithms: vec![JwtAlgorithm::ES256, JwtAlgorithm::EdDSA],
            user_claim: "sub".into(),
            key: "k".into(),
            leeway_s: 60,
            jwks_refresh_s: 300,
        }
    }

    fn enc(v: &Value) -> String {
        URL_SAFE_NO_PAD.encode(v.to_string())
    }

    struct Es {
        pair: EcdsaKeyPair,
    }

    impl Es {
        fn new() -> Self {
            let rng = SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
            Self {
                pair: EcdsaKeyPair::from_pkcs8(
                    &ECDSA_P256_SHA256_FIXED_SIGNING,
                    pkcs8.as_ref(),
                    &rng,
                )
                .unwrap(),
            }
        }
        fn public(&self, kid: Option<&str>) -> PublicKey {
            PublicKey {
                kid: kid.map(str::to_string),
                alg: None,
                kind: KeyKind::P256,
                material: KeyMaterial::Raw(self.pair.public_key().as_ref().to_vec()),
            }
        }
        fn sign(&self, header: Value, claims: Value) -> String {
            let msg = format!("{}.{}", enc(&header), enc(&claims));
            let sig = self
                .pair
                .sign(&SystemRandom::new(), msg.as_bytes())
                .unwrap();
            format!("{msg}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
        }
    }

    fn verifier(keys: Vec<PublicKey>) -> JwtVerifier {
        JwtVerifier {
            cfg: cfg(),
            keys: KeySource::Static(Arc::new(keys)),
        }
    }

    fn claims(now: f64) -> Value {
        json!({"iss":"https://idp.example","aud":["other","shield"],"sub":"alice",
               "exp": now as i64 + 300, "nbf": now as i64 - 10, "iat": now as i64})
    }

    #[tokio::test]
    async fn es256_valid_and_claim_checks() {
        let es = Es::new();
        let v = verifier(vec![es.public(Some("k1"))]);
        let now = now_secs();
        let hdr = json!({"alg":"ES256","typ":"JWT","kid":"k1"});
        assert_eq!(
            v.verify(&es.sign(hdr.clone(), claims(now))).await.unwrap(),
            "alice"
        );

        let bad = |f: &dyn Fn(&mut Value)| {
            let mut c = claims(now);
            f(&mut c);
            es.sign(hdr.clone(), c)
        };
        let cases: Vec<(String, JwtError)> = vec![
            (
                bad(&|c| c["exp"] = json!(now as i64 - 61)),
                JwtError::Claims("exp"),
            ),
            (
                bad(&|c| c["exp"] = json!(format!("{}", now as i64 + 300))),
                JwtError::Claims("exp"),
            ),
            (
                bad(&|c| {
                    c.as_object_mut().unwrap().remove("exp");
                }),
                JwtError::Claims("exp"),
            ),
            (
                bad(&|c| c["nbf"] = json!(now as i64 + 120)),
                JwtError::Claims("nbf"),
            ),
            (bad(&|c| c["nbf"] = json!(null)), JwtError::Claims("nbf")),
            (
                bad(&|c| c["iss"] = json!("https://evil.example")),
                JwtError::Claims("iss"),
            ),
            (bad(&|c| c["aud"] = json!("other")), JwtError::Claims("aud")),
            (
                bad(&|c| c["aud"] = json!(["shield", 1])),
                JwtError::Claims("aud"),
            ),
            (bad(&|c| c["sub"] = json!(42)), JwtError::Claims("user")),
        ];
        for (tok, want) in cases {
            assert_eq!(v.verify(&tok).await.unwrap_err(), want);
        }
        // Within leeway.
        let tok = bad(&|c| c["exp"] = json!(now as i64 - 30));
        assert!(v.verify(&tok).await.is_ok());
    }

    #[tokio::test]
    async fn rejects_bad_algorithms_signatures_and_shapes() {
        let es = Es::new();
        let v = verifier(vec![es.public(None)]);
        let now = now_secs();
        let good = es.sign(json!({"alg":"ES256"}), claims(now));

        // alg none / HMAC / not allowed.
        let unsigned = format!("{}.{}.", enc(&json!({"alg":"none"})), enc(&claims(now)));
        assert_eq!(v.verify(&unsigned).await.unwrap_err(), JwtError::Algorithm);
        let (h, rest) = good.split_once('.').unwrap();
        let _ = h;
        let hs = format!("{}.{rest}", enc(&json!({"alg":"HS256"})));
        assert_eq!(v.verify(&hs).await.unwrap_err(), JwtError::Algorithm);
        let rs = format!("{}.{rest}", enc(&json!({"alg":"RS256"})));
        assert_eq!(v.verify(&rs).await.unwrap_err(), JwtError::Algorithm);

        // Tampered payload / signature by another key.
        let (head, _) = good.rsplit_once('.').unwrap();
        let (h, _) = head.split_once('.').unwrap();
        let mut c = claims(now);
        c["sub"] = json!("admin");
        let sig = good.rsplit('.').next().unwrap();
        let tampered = format!("{h}.{}.{sig}", enc(&c));
        assert_eq!(v.verify(&tampered).await.unwrap_err(), JwtError::Signature);
        let other = Es::new().sign(json!({"alg":"ES256"}), claims(now));
        assert_eq!(v.verify(&other).await.unwrap_err(), JwtError::Signature);

        // kid mismatch, crit, duplicate header keys, extra segments.
        let v2 = verifier(vec![es.public(Some("k1"))]);
        let wrong_kid = es.sign(json!({"alg":"ES256","kid":"k2"}), claims(now));
        assert_eq!(v2.verify(&wrong_kid).await.unwrap_err(), JwtError::NoKey);
        let crit = es.sign(json!({"alg":"ES256","crit":["x"]}), claims(now));
        assert_eq!(v.verify(&crit).await.unwrap_err(), JwtError::Malformed);
        let dup_header = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","alg":"none"}"#);
        let dup = format!("{dup_header}.{rest}");
        assert_eq!(v.verify(&dup).await.unwrap_err(), JwtError::Malformed);
        assert_eq!(
            v.verify(&format!("{good}.x")).await.unwrap_err(),
            JwtError::Malformed
        );
        assert!(looks_like_jwt(&good));
        assert!(!looks_like_jwt("client-key-123"));
    }

    #[tokio::test]
    async fn eddsa_and_key_type_confusion() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ed = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let ed_pub = PublicKey {
            kid: None,
            alg: None,
            kind: KeyKind::Ed25519,
            material: KeyMaterial::Raw(ed.public_key().as_ref().to_vec()),
        };
        let now = now_secs();
        let msg = format!("{}.{}", enc(&json!({"alg":"EdDSA"})), enc(&claims(now)));
        let tok = format!(
            "{msg}.{}",
            URL_SAFE_NO_PAD.encode(ed.sign(msg.as_bytes()).as_ref())
        );
        assert_eq!(
            verifier(vec![ed_pub.clone()]).verify(&tok).await.unwrap(),
            "alice"
        );
        // The same token claiming ES256 finds no P-256 key.
        let es = Es::new();
        let v = verifier(vec![ed_pub, es.public(None)]);
        let (_, rest) = tok.split_once('.').unwrap();
        let swapped = format!("{}.{rest}", enc(&json!({"alg":"ES256"})));
        assert_eq!(v.verify(&swapped).await.unwrap_err(), JwtError::Signature);
    }

    #[test]
    fn jwks_parsing() {
        let es = Es::new();
        let point = es.pair.public_key().as_ref();
        let jwks = json!({"keys":[
            {"kty":"EC","crv":"P-256","kid":"a","use":"sig",
             "x":URL_SAFE_NO_PAD.encode(&point[1..33]),"y":URL_SAFE_NO_PAD.encode(&point[33..])},
            {"kty":"EC","crv":"P-256","kid":"enc","use":"enc","x":"AA","y":"AA"},
            {"kty":"oct","k":"c2VjcmV0"},
            {"kty":"RSA","kid":"r","n":"AQAB","e":"AQAB","alg":"RS256"}
        ]});
        let keys = parse_jwks(jwks.to_string().as_bytes()).unwrap();
        let kids: Vec<_> = keys.iter().map(|k| k.kid.clone().unwrap()).collect();
        assert_eq!(kids, ["a", "r"]);
        assert!(matches!(&keys[0].material, KeyMaterial::Raw(p) if p == point));
    }
}
