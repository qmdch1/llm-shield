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
//! [`JwtVerifier::verify`] returns the user claim,
//! [`JwtVerifier::verify_claims`] (same checks) every claim and `exp`
//! (single sign-on of the admin API maps roles from them).
//!
//! Keys come from PEM files (SPKI) or a JWKS URL cached for
//! `jwks_refresh_s`; an unknown `kid` triggers an early refresh at most
//! every [`MIN_REFETCH`]. Refreshes are single-flight and never block
//! requests that can be verified with the current keys; keys older than
//! `jwks_max_age_s` are dropped (fail closed) (ING-7). Keys are fetched
//! directly, or through `auth.key_fetch_proxy` when it is set (an
//! explicit HTTP proxy; proxy environment variables are never read).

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

/// JWKS keys with a single-flight refresh (ING-7).
///
/// The state lock is a plain mutex held only to read or swap the key set,
/// never across the fetch. Of the requests that find the keys due for a
/// refresh, one fetches; with current keys in hand the others (and the
/// periodic refresh itself, which runs in the background) keep verifying
/// with them. Only requests that cannot be served without new keys (no
/// keys yet, keys past `max_age`, unknown `kid`) wait for the fetch in
/// flight. Keys older than `max_age` are never used: JWT auth fails closed
/// while the JWKS endpoint stays unreachable.
struct JwksCache {
    url: String,
    /// Fetches go through `auth.key_fetch_proxy`.
    uses_proxy: bool,
    /// The user info of `auth.key_fetch_proxy`, removed from logged errors.
    proxy_userinfo: Option<String>,
    refresh: Duration,
    max_age: Duration,
    min_refetch: Duration,
    client: reqwest::Client,
    state: std::sync::Mutex<JwksState>,
    /// Held by the one fetch in flight.
    refreshing: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Default)]
struct JwksState {
    keys: Arc<Vec<PublicKey>>,
    fetched_at: Option<Instant>,
    attempted_at: Option<Instant>,
}

/// What a request needs from the cache.
struct Snapshot {
    /// Keys usable now (`None`: none, or past the max age).
    keys: Option<Arc<Vec<PublicKey>>>,
    stale: bool,
    unknown_kid: bool,
    may_retry: bool,
}

/// The user info (`user:password`) of a proxy URL, if any.
fn proxy_userinfo(proxy: &str) -> Option<String> {
    let rest = proxy.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let (user, _) = authority.rsplit_once('@')?;
    (!user.is_empty()).then(|| user.to_string())
}

/// The HTTP client of key fetches: a timeout, no redirects, certificates
/// verified as for every client. With `proxy` (`auth.key_fetch_proxy`)
/// every fetch goes through that proxy (`CONNECT` for https; its user
/// info, if any, becomes `Proxy-Authorization` for the proxy only);
/// without, fetches are direct. Proxy environment variables are never
/// read either way.
fn key_client(
    builder: reqwest::ClientBuilder,
    proxy: Option<&str>,
) -> Result<reqwest::Client, String> {
    let builder = builder
        .timeout(JWKS_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none());
    let builder = match proxy {
        // The value is not repeated: its user info may hold a password.
        Some(p) => builder.proxy(
            reqwest::Proxy::all(p).map_err(|_| "auth.key_fetch_proxy is not a valid proxy URL")?,
        ),
        None => builder.no_proxy(),
    };
    builder.build().map_err(|e| e.to_string())
}

impl JwksCache {
    fn new(
        url: &str,
        refresh: Duration,
        max_age: Duration,
        min_refetch: Duration,
        proxy: Option<&str>,
    ) -> Result<Self, String> {
        Self::with_builder(
            url,
            refresh,
            max_age,
            min_refetch,
            proxy,
            crate::tls::http_client_builder(),
        )
    }

    /// [`JwksCache::new`] on `builder` (tests: a builder with their own
    /// trust roots).
    fn with_builder(
        url: &str,
        refresh: Duration,
        max_age: Duration,
        min_refetch: Duration,
        proxy: Option<&str>,
        builder: reqwest::ClientBuilder,
    ) -> Result<Self, String> {
        Ok(Self {
            url: url.to_string(),
            uses_proxy: proxy.is_some(),
            proxy_userinfo: proxy.and_then(proxy_userinfo),
            refresh,
            max_age,
            min_refetch,
            client: key_client(builder, proxy)?,
            state: Default::default(),
            refreshing: Default::default(),
        })
    }

    fn snapshot(&self, kid: Option<&str>) -> Snapshot {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let fresh_enough = st.fetched_at.is_some_and(|t| t.elapsed() < self.max_age);
        Snapshot {
            keys: fresh_enough.then(|| st.keys.clone()),
            stale: st.fetched_at.is_none_or(|t| t.elapsed() >= self.refresh),
            unknown_kid: kid.is_some_and(|k| !st.keys.iter().any(|p| p.kid.as_deref() == Some(k))),
            may_retry: st
                .attempted_at
                .is_none_or(|t| t.elapsed() >= self.min_refetch),
        }
    }

    /// Current keys; refreshes when stale or when `kid` is unknown. An
    /// empty set when no keys younger than `max_age` are available.
    async fn keys(self: &Arc<Self>, kid: Option<&str>) -> Arc<Vec<PublicKey>> {
        let snap = self.snapshot(kid);
        match snap.keys {
            Some(keys) if !snap.unknown_kid => {
                if snap.stale && snap.may_retry {
                    // Background refresh; this request goes on with `keys`.
                    if let Ok(guard) = self.refreshing.clone().try_lock_owned() {
                        let this = self.clone();
                        tokio::spawn(async move {
                            this.refresh_locked().await;
                            drop(guard);
                        });
                    }
                }
                keys
            }
            _ => {
                if snap.may_retry {
                    // Join the fetch in flight (or start one), then look again.
                    let _guard = self.refreshing.lock().await;
                    let again = self.snapshot(kid);
                    if (again.keys.is_none() || again.unknown_kid) && again.may_retry {
                        self.refresh_locked().await;
                    }
                }
                self.snapshot(kid).keys.unwrap_or_default()
            }
        }
    }

    /// Fetches and installs new keys. The caller holds `refreshing`.
    async fn refresh_locked(&self) {
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st
                .attempted_at
                .is_some_and(|t| t.elapsed() < self.min_refetch)
            {
                return;
            }
            st.attempted_at = Some(Instant::now());
        }
        match self.fetch().await {
            Ok(keys) => {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.keys = Arc::new(keys);
                st.fetched_at = Some(Instant::now());
            }
            // Keep serving the previous keys until they reach `max_age`.
            Err(e) => {
                // By structure (the user info of every URL in the text), then
                // the proxy's own user info wherever else it appears.
                let mut e = crate::auth::outbound::redact_url_userinfo(&e);
                if let Some(u) = &self.proxy_userinfo {
                    e = e.replace(u.as_str(), "<redacted>");
                }
                tracing::warn!(
                    url = %crate::auth::outbound::redact_url_userinfo(&self.url),
                    via_proxy = self.uses_proxy,
                    error = %e,
                    "JWKS fetch failed"
                )
            }
        }
    }

    async fn fetch(&self) -> Result<Vec<PublicKey>, String> {
        let resp = self
            .client
            .get(&self.url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| crate::auth::outbound::redacted_error_chain(&e))?;
        if !resp.status().is_success() {
            return Err(format!("status {}", resp.status()));
        }
        let mut buf = Vec::new();
        let mut body = resp.bytes_stream();
        while let Some(chunk) = body.next().await {
            let chunk = chunk.map_err(|e| crate::auth::outbound::redacted_error_chain(&e))?;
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
    Jwks(Arc<JwksCache>),
}

/// A verified token ([`JwtVerifier::verify_claims`]).
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedToken {
    /// Every claim of the token. Checked: `exp`, `nbf`, `iat`, `iss`,
    /// `aud` and the user claim; the others are as the issuer signed them.
    pub claims: Map<String, Value>,
    /// `exp` (unix seconds).
    pub exp: f64,
    /// The user claim (`user_claim`).
    pub user: String,
}

/// Verifies JWT bearer tokens for `auth.jwt`, and Cloudflare Access
/// application tokens for `auth.cloudflare_access`
/// ([`JwtVerifier::cloudflare_access`]).
pub struct JwtVerifier {
    cfg: JwtConfig,
    keys: KeySource,
    /// Claims that name the user, in order: the first one present with a
    /// non-empty string wins (`[user_claim]` for `auth.jwt`).
    user_claims: Vec<String>,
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
    /// Loads static keys (PEM files) or prepares the JWKS cache (direct
    /// fetches).
    pub fn new(cfg: &JwtConfig) -> Result<Self, String> {
        Self::with_proxy(cfg, None)
    }

    /// [`JwtVerifier::new`], the JWKS fetched through `proxy`
    /// (`auth.key_fetch_proxy`) when one is given.
    pub fn with_proxy(cfg: &JwtConfig, proxy: Option<&str>) -> Result<Self, String> {
        let keys = match &cfg.jwks_url {
            Some(url) => KeySource::Jwks(Arc::new(JwksCache::new(
                url,
                Duration::from_secs(cfg.jwks_refresh_s),
                Duration::from_secs(cfg.jwks_max_age_s),
                MIN_REFETCH,
                proxy,
            )?)),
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
            user_claims: vec![cfg.user_claim.clone()],
        })
    }

    /// The verifier of `auth.cloudflare_access`: RS256 only (the one
    /// algorithm Cloudflare Access signs with), keys from the team
    /// domain's certs endpoint, `iss` = `https://<team_domain>`, `aud`
    /// one of the configured AUD tags. The user is `email`, or
    /// `common_name` for a service token (whose `sub` is empty). The keys
    /// are fetched through `proxy` (`auth.key_fetch_proxy`) when given.
    pub fn cloudflare_access(
        cfg: &shield_config::CloudflareAccessConfig,
        proxy: Option<&str>,
    ) -> Result<Self, String> {
        let mut v = Self::with_proxy(&cfg.verifier_config(), proxy)?;
        v.user_claims = vec!["email".into(), "common_name".into()];
        Ok(v)
    }

    /// Verifies `token`; returns the user claim.
    pub async fn verify(&self, token: &str) -> Result<String, JwtError> {
        self.verify_at(token, now_secs()).await
    }

    /// Verifies `token` exactly like [`JwtVerifier::verify`]; returns all
    /// its claims, `exp` and the user claim (e.g. for role claims).
    pub async fn verify_claims(&self, token: &str) -> Result<VerifiedToken, JwtError> {
        self.verify_claims_at(token, now_secs()).await
    }

    async fn verify_at(&self, token: &str, now: f64) -> Result<String, JwtError> {
        self.verify_claims_at(token, now).await.map(|v| v.user)
    }

    async fn verify_claims_at(&self, token: &str, now: f64) -> Result<VerifiedToken, JwtError> {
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
        let Value::Object(claims) = claims else {
            return Err(JwtError::Malformed);
        };
        let (user, exp) = self.check_claims(&claims, now)?;
        Ok(VerifiedToken { claims, exp, user })
    }

    /// The user claim and `exp` of checked claims.
    fn check_claims(&self, c: &Map<String, Value>, now: f64) -> Result<(String, f64), JwtError> {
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
        for claim in &self.user_claims {
            match c.get(claim) {
                None => {}
                Some(Value::String(u)) if u.trim().is_empty() => {}
                Some(Value::String(u)) if u.len() <= 256 => return Ok((u.clone(), exp)),
                Some(_) => return Err(JwtError::Claims("user")),
            }
        }
        Err(JwtError::Claims("user"))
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
            jwks_max_age_s: 86400,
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
        let cfg = cfg();
        JwtVerifier {
            user_claims: vec![cfg.user_claim.clone()],
            cfg,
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
    async fn verify_claims_returns_the_claims_and_exp() {
        let es = Es::new();
        let v = verifier(vec![es.public(Some("k1"))]);
        let now = now_secs();
        let hdr = json!({"alg":"ES256","kid":"k1"});
        let mut c = claims(now);
        c["realm_access"] = json!({"roles": ["shield-ops"]});
        c["amr"] = json!(["pwd", "otp"]);
        let tok = es.sign(hdr.clone(), c.clone());
        let got = v.verify_claims(&tok).await.unwrap();
        assert_eq!(got.user, "alice");
        assert_eq!(got.exp, (now as i64 + 300) as f64);
        assert_eq!(Value::Object(got.claims.clone()), c);
        assert_eq!(v.verify(&tok).await.unwrap(), got.user);

        // The same checks as verify, with the same errors.
        let expired = {
            let mut c = claims(now);
            c["exp"] = json!(now as i64 - 61);
            es.sign(hdr.clone(), c)
        };
        assert_eq!(
            v.verify_claims(&expired).await.unwrap_err(),
            JwtError::Claims("exp")
        );
        let wrong_aud = {
            let mut c = claims(now);
            c["aud"] = json!("other");
            es.sign(hdr.clone(), c)
        };
        assert_eq!(
            v.verify_claims(&wrong_aud).await.unwrap_err(),
            JwtError::Claims("aud")
        );
        let other_key = Es::new().sign(hdr, claims(now));
        assert_eq!(
            v.verify_claims(&other_key).await.unwrap_err(),
            JwtError::Signature
        );
        // Claims that are not an object.
        let msg = format!(
            "{}.{}",
            enc(&json!({"alg":"ES256","kid":"k1"})),
            enc(&json!(["x"]))
        );
        let sig = es.pair.sign(&SystemRandom::new(), msg.as_bytes()).unwrap();
        let array = format!("{msg}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()));
        assert_eq!(
            v.verify_claims(&array).await.unwrap_err(),
            JwtError::Malformed
        );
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

    /// JWKS test server: the first fetch answers at once with `k1`; later
    /// fetches wait `delay` and answer `status`.
    async fn jwks_server(
        delay: Duration,
        status: u16,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let es = Es::new();
        let p = es.pair.public_key().as_ref().to_vec();
        let jwks = json!({"keys":[{"kty":"EC","crv":"P-256","kid":"k1",
            "x":URL_SAFE_NO_PAD.encode(&p[1..33]),"y":URL_SAFE_NO_PAD.encode(&p[33..])}]});
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        let app = axum::Router::new().route(
            "/jwks",
            axum::routing::get(move || {
                let n = h.fetch_add(1, Ordering::SeqCst);
                let jwks = jwks.clone();
                async move {
                    if n > 0 {
                        tokio::time::sleep(delay).await;
                    }
                    let code = if n == 0 { 200 } else { status };
                    (
                        axum::http::StatusCode::from_u16(code).unwrap(),
                        axum::Json(jwks),
                    )
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (format!("http://{addr}/jwks"), hits)
    }

    /// ING-7: a slow refresh does not stall requests that hold valid keys,
    /// and concurrent requests share one fetch.
    #[tokio::test]
    async fn jwks_refresh_does_not_block_and_is_single_flight() {
        use std::sync::atomic::Ordering;
        let (url, hits) = jwks_server(Duration::from_secs(3), 200).await;
        let cache = Arc::new(
            JwksCache::new(
                &url,
                Duration::from_millis(50),
                Duration::from_secs(60),
                Duration::ZERO,
                None,
            )
            .unwrap(),
        );
        assert_eq!(cache.keys(Some("k1")).await.len(), 1);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let start = Instant::now();
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let c = cache.clone();
            tasks.push(tokio::spawn(async move { c.keys(Some("k1")).await.len() }));
        }
        for t in tasks {
            assert_eq!(t.await.unwrap(), 1);
        }
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "requests waited for the JWKS fetch: {:?}",
            start.elapsed()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(hits.load(Ordering::SeqCst), 2, "one refresh in flight");
    }

    /// ING-7: when refreshes keep failing, keys are dropped at max age.
    #[tokio::test]
    async fn jwks_keys_expire_after_max_age() {
        let (url, _) = jwks_server(Duration::ZERO, 500).await;
        let cache = Arc::new(
            JwksCache::new(
                &url,
                Duration::from_millis(50),
                Duration::from_millis(300),
                Duration::ZERO,
                None,
            )
            .unwrap(),
        );
        assert_eq!(cache.keys(Some("k1")).await.len(), 1);
        tokio::time::sleep(Duration::from_millis(100)).await;
        // Refresh fails: previous keys still served (younger than max age).
        assert_eq!(cache.keys(Some("k1")).await.len(), 1);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(cache.keys(Some("k1")).await.is_empty(), "stale keys served");
    }

    // ------------------------------------------------ Cloudflare Access

    /// Test-only RSA keys (generated for these tests, never used anywhere
    /// else): base64 PKCS#8 DER.
    const RSA_K1: &str = include_str!("../tests/fixtures/cf_access_test_rsa_1.pk8.b64");
    const RSA_K2: &str = include_str!("../tests/fixtures/cf_access_test_rsa_2.pk8.b64");

    struct Rsa(ring::signature::RsaKeyPair);

    impl Rsa {
        fn load(b64: &str) -> Self {
            use base64::engine::general_purpose::STANDARD;
            let der = STANDARD.decode(b64.trim()).unwrap();
            Self(ring::signature::RsaKeyPair::from_pkcs8(&der).unwrap())
        }
        fn jwk(&self, kid: &str) -> Value {
            let c = ring::rsa::PublicKeyComponents::<Vec<u8>>::from(self.0.public());
            json!({"kid":kid,"kty":"RSA","alg":"RS256","use":"sig",
                   "e":URL_SAFE_NO_PAD.encode(&c.e),"n":URL_SAFE_NO_PAD.encode(&c.n)})
        }
        fn sign(&self, header: Value, claims: Value) -> String {
            let msg = format!("{}.{}", enc(&header), enc(&claims));
            let mut sig = vec![0u8; self.0.public().modulus_len()];
            self.0
                .sign(
                    &signature::RSA_PKCS1_SHA256,
                    &SystemRandom::new(),
                    msg.as_bytes(),
                    &mut sig,
                )
                .unwrap();
            format!("{msg}.{}", URL_SAFE_NO_PAD.encode(sig))
        }
    }

    fn cf_cfg(url: &str) -> shield_config::CloudflareAccessConfig {
        shield_config::CloudflareAccessConfig {
            team_domain: "example.cloudflareaccess.com".into(),
            audience: vec!["aud-tag-1".into()],
            key: None,
            leeway_s: 30,
            certs_url: Some(url.into()),
        }
    }

    fn cf_claims(now: f64) -> Value {
        json!({"aud":["aud-tag-1"],"email":"alice@example.com","exp":now as i64 + 300,
               "iat":now as i64,"nbf":now as i64 - 5,"iss":"https://example.cloudflareaccess.com",
               "type":"app","identity_nonce":"n","sub":"7335d417-61da-459d-899c-0a01c76a2f94",
               "country":"US"})
    }

    /// Certs endpoint in Cloudflare's shape (`keys`, `public_cert`,
    /// `public_certs`); `kids` can be changed while it runs.
    async fn certs_server(
        keys: Arc<std::sync::Mutex<Vec<Value>>>,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        let app = axum::Router::new().route(
            "/cdn-cgi/access/certs",
            axum::routing::get(move || {
                h.fetch_add(1, Ordering::SeqCst);
                let keys = keys.lock().unwrap().clone();
                async move {
                    axum::Json(json!({"keys": keys,
                        "public_cert": {"kid": "x", "cert": "-----BEGIN CERTIFICATE-----"},
                        "public_certs": [{"kid": "x", "cert": "-----BEGIN CERTIFICATE-----"}]}))
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (format!("http://{addr}/cdn-cgi/access/certs"), hits)
    }

    fn cf_verifier(url: &str, min_refetch: Duration) -> JwtVerifier {
        let mut v = JwtVerifier::cloudflare_access(&cf_cfg(url), None).unwrap();
        let c = cf_cfg(url).verifier_config();
        v.keys = KeySource::Jwks(Arc::new(
            JwksCache::new(
                url,
                Duration::from_secs(c.jwks_refresh_s),
                Duration::from_secs(c.jwks_max_age_s),
                min_refetch,
                None,
            )
            .unwrap(),
        ));
        v
    }

    #[tokio::test]
    async fn cloudflare_access_tokens() {
        let k1 = Rsa::load(RSA_K1);
        let k2 = Rsa::load(RSA_K2);
        let keys = Arc::new(std::sync::Mutex::new(vec![k1.jwk("k1")]));
        let (url, _) = certs_server(keys).await;
        let v = cf_verifier(&url, MIN_REFETCH);
        let now = now_secs();
        let hdr = json!({"alg":"RS256","kid":"k1","typ":"JWT"});
        assert_eq!(
            v.verify(&k1.sign(hdr.clone(), cf_claims(now)))
                .await
                .unwrap(),
            "alice@example.com"
        );
        // A service token: no email, empty sub, the client id in common_name.
        let mut svc = cf_claims(now);
        svc.as_object_mut().unwrap().remove("email");
        svc["sub"] = json!("");
        svc["common_name"] = json!("0123abcd.access");
        assert_eq!(
            v.verify(&k1.sign(hdr.clone(), svc.clone())).await.unwrap(),
            "0123abcd.access"
        );
        svc.as_object_mut().unwrap().remove("common_name");
        assert_eq!(
            v.verify(&k1.sign(hdr.clone(), svc)).await.unwrap_err(),
            JwtError::Claims("user")
        );

        let bad = |f: &dyn Fn(&mut Value)| {
            let mut c = cf_claims(now);
            f(&mut c);
            k1.sign(hdr.clone(), c)
        };
        for (tok, want) in [
            (
                bad(&|c| c["aud"] = json!(["other"])),
                JwtError::Claims("aud"),
            ),
            (
                bad(&|c| c["iss"] = json!("https://other.cloudflareaccess.com")),
                JwtError::Claims("iss"),
            ),
            (
                bad(&|c| c["iss"] = json!("https://example.cloudflareaccess.com/")),
                JwtError::Claims("iss"),
            ),
            (
                bad(&|c| c["exp"] = json!(now as i64 - 120)),
                JwtError::Claims("exp"),
            ),
            (
                bad(&|c| c["nbf"] = json!(now as i64 + 120)),
                JwtError::Claims("nbf"),
            ),
            // Signed by another key under k1's kid.
            (k2.sign(hdr.clone(), cf_claims(now)), JwtError::Signature),
            // Unknown kid (the endpoint has no k2).
            (
                k2.sign(json!({"alg":"RS256","kid":"k2"}), cf_claims(now)),
                JwtError::NoKey,
            ),
            // Only RS256.
            (
                k1.sign(json!({"alg":"PS256","kid":"k1"}), cf_claims(now)),
                JwtError::Algorithm,
            ),
            (
                format!("{}.{}.", enc(&json!({"alg":"none"})), enc(&cf_claims(now))),
                JwtError::Algorithm,
            ),
        ] {
            assert_eq!(v.verify(&tok).await.unwrap_err(), want);
        }
        // Within the 30 s leeway, with the time taken afresh: the cases
        // above can take seconds on a loaded runner.
        let now = now_secs();
        let mut c = cf_claims(now);
        c["exp"] = json!(now as i64 - 15);
        assert!(v.verify(&k1.sign(hdr.clone(), c)).await.is_ok());
    }

    /// An unknown `kid` fetches the keys again (key rotation), but at most
    /// once per `min_refetch`.
    #[tokio::test]
    async fn cloudflare_access_unknown_kid_refreshes_rate_limited() {
        use std::sync::atomic::Ordering;
        let k1 = Rsa::load(RSA_K1);
        let k2 = Rsa::load(RSA_K2);
        let keys = Arc::new(std::sync::Mutex::new(vec![k1.jwk("k1")]));
        let (url, hits) = certs_server(keys.clone()).await;
        let v = cf_verifier(&url, Duration::from_millis(400));
        let now = now_secs();
        let t1 = k1.sign(json!({"alg":"RS256","kid":"k1"}), cf_claims(now));
        let t2 = k2.sign(json!({"alg":"RS256","kid":"k2"}), cf_claims(now));
        assert!(v.verify(&t1).await.is_ok());
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        // Rotation: k2 appears on the endpoint.
        keys.lock().unwrap().push(k2.jwk("k2"));
        // Too soon after the last fetch: no new fetch, refused.
        assert_eq!(v.verify(&t2).await.unwrap_err(), JwtError::NoKey);
        assert_eq!(v.verify(&t2).await.unwrap_err(), JwtError::NoKey);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "unknown kids are rate limited"
        );
        tokio::time::sleep(Duration::from_millis(450)).await;
        assert_eq!(v.verify(&t2).await.unwrap(), "alice@example.com");
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        // Known kids do not fetch.
        assert!(v.verify(&t1).await.is_ok());
        assert!(v.verify(&t2).await.is_ok());
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    // ------------------------------------------- auth.key_fetch_proxy

    /// A test CA (PEM) and a server certificate and key for `host`
    /// signed by it.
    fn tls_material(host: &str) -> (String, String, String) {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, SanType};
        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
        let issuer = Issuer::new(ca, ca_key);
        let key = KeyPair::generate().unwrap();
        let mut leaf = CertificateParams::new(Vec::<String>::new()).unwrap();
        leaf.subject_alt_names = vec![SanType::DnsName(host.try_into().unwrap())];
        let cert = leaf.signed_by(&key, &issuer).unwrap();
        (ca_pem, cert.pem(), key.serialize_pem())
    }

    /// Reads an HTTP head (up to the blank line) from `s`.
    async fn read_head<S: tokio::io::AsyncRead + Unpin>(s: &mut S) -> String {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            if s.read(&mut byte).await.unwrap_or(0) == 0 {
                break;
            }
            buf.push(byte[0]);
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    /// An HTTPS JWKS endpoint for `keys.example.com` (one Ed25519 key,
    /// `kid` k1). Returns its address, its CA and the request heads it got.
    async fn tls_jwks_server() -> (
        std::net::SocketAddr,
        String,
        Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use tokio::io::AsyncWriteExt;
        let (ca, cert, key) = tls_material("keys.example.com");
        let certs = CertificateDer::pem_slice_iter(cert.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
        let server =
            rustls::ServerConfig::builder_with_provider(shield_tls::shared_crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let heads = Arc::new(std::sync::Mutex::new(Vec::new()));
        let h = heads.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = l.accept().await {
                let (acceptor, h) = (acceptor.clone(), h.clone());
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let head = read_head(&mut tls).await;
                    h.lock().unwrap().push(head);
                    let body = json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k1",
                        "x": URL_SAFE_NO_PAD.encode([7u8; 32])}]})
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                         content-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        (addr, ca, heads)
    }

    /// A forward proxy that answers `CONNECT` and tunnels every request to
    /// `target` (whatever host it names). Returns its address and the
    /// request heads it got.
    async fn connect_proxy(
        target: std::net::SocketAddr,
    ) -> (std::net::SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::AsyncWriteExt;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let heads = Arc::new(std::sync::Mutex::new(Vec::new()));
        let h = heads.clone();
        tokio::spawn(async move {
            while let Ok((mut client, _)) = l.accept().await {
                let h = h.clone();
                tokio::spawn(async move {
                    let head = read_head(&mut client).await;
                    let connect = head.starts_with("CONNECT ");
                    h.lock().unwrap().push(head);
                    if !connect {
                        let _ = client
                            .write_all(
                                b"HTTP/1.1 405 Method Not Allowed\r\ncontent-length: 0\r\n\r\n",
                            )
                            .await;
                        return;
                    }
                    let Ok(mut upstream) = tokio::net::TcpStream::connect(target).await else {
                        return;
                    };
                    let _ = client
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await;
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        (addr, heads)
    }

    /// A client builder that trusts only `ca_pem`.
    fn trusting(ca_pem: &str) -> reqwest::ClientBuilder {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::CertificateDer;
        let mut roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            roots.add(c.unwrap()).unwrap();
        }
        let cfg = rustls::ClientConfig::builder_with_provider(shield_tls::shared_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        crate::tls::http_client_builder().tls_backend_preconfigured(cfg)
    }

    fn proxied_cache(proxy: &str, builder: reqwest::ClientBuilder) -> Arc<JwksCache> {
        Arc::new(
            JwksCache::with_builder(
                "https://keys.example.com/jwks",
                Duration::from_secs(300),
                Duration::from_secs(3600),
                Duration::ZERO,
                Some(proxy),
                builder,
            )
            .unwrap(),
        )
    }

    /// With `auth.key_fetch_proxy` the keys are fetched through the proxy
    /// (`CONNECT` to the key host); the proxy's user info goes to the
    /// proxy as `Proxy-Authorization` and nowhere else; the key server's
    /// certificate is still verified through the tunnel.
    #[tokio::test]
    async fn keys_fetched_through_connect_proxy() {
        use base64::engine::general_purpose::STANDARD;
        let (jwks, ca, served) = tls_jwks_server().await;
        let (proxy, seen) = connect_proxy(jwks).await;
        let password = ["pr0xy", "-pass"].concat();
        let url = format!("http://fetcher:{password}@{proxy}");
        let cache = proxied_cache(&url, trusting(&ca));
        assert_eq!(cache.keys(Some("k1")).await.len(), 1);
        let heads = seen.lock().unwrap().clone();
        assert_eq!(heads.len(), 1, "{heads:?}");
        let head = heads[0].to_ascii_lowercase();
        assert!(
            head.starts_with("connect keys.example.com:443 http/1.1"),
            "{head}"
        );
        let basic = STANDARD
            .encode(format!("fetcher:{password}"))
            .to_ascii_lowercase();
        assert!(
            head.contains(&format!("proxy-authorization: basic {basic}")),
            "{head}"
        );
        let served = served.lock().unwrap().clone();
        assert_eq!(served.len(), 1);
        assert!(served[0].starts_with("GET /jwks HTTP/1.1"), "{served:?}");
        let inner = served[0].to_ascii_lowercase();
        assert!(
            !inner.contains("proxy-authorization") && !inner.contains(&password),
            "the proxy credentials reached the key server: {inner}"
        );

        // A proxy URL without user info: no Proxy-Authorization at all.
        let (proxy, seen) = connect_proxy(jwks).await;
        let cache = proxied_cache(&format!("http://{proxy}"), trusting(&ca));
        assert_eq!(cache.keys(Some("k1")).await.len(), 1);
        let head = seen.lock().unwrap()[0].to_ascii_lowercase();
        assert!(head.starts_with("connect "), "{head}");
        assert!(!head.contains("proxy-authorization"), "{head}");

        // Certificates are verified through the tunnel: the default trust
        // roots do not know the test CA, so no keys.
        let (proxy, seen) = connect_proxy(jwks).await;
        let cache = proxied_cache(
            &format!("http://{proxy}"),
            crate::tls::http_client_builder(),
        );
        assert!(cache.keys(Some("k1")).await.is_empty());
        assert_eq!(seen.lock().unwrap().len(), 1, "the fetch went to the proxy");
    }

    #[test]
    fn proxy_user_info_is_found_for_redaction() {
        assert_eq!(
            proxy_userinfo("http://u:p@proxy.example.com:3128").as_deref(),
            Some("u:p")
        );
        assert_eq!(proxy_userinfo("http://proxy.example.com:3128"), None);
        assert_eq!(proxy_userinfo("https://@proxy.example.com"), None);
        assert!(key_client(crate::tls::http_client_builder(), Some("not a url")).is_err());
    }
}
