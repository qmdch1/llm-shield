//! Tenant identity helpers: principal strings and prefix-cache salts (D112).
//!
//! vLLM salts the hash of the first KV block with the per-request
//! `cache_salt`, so prefix-cache hits (and their timing side channel) are
//! confined to requests that carry the same salt. Shield derives the salt
//! from the authenticated principal and a server secret; clients can never
//! choose it (`cache_salt` is a server-owned field).

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use shield_config::CacheIsolation;
use shield_core::Source;

/// Name of the vLLM request field.
pub(crate) const CACHE_SALT_FIELD: &str = "cache_salt";
/// Hex characters of the HMAC kept (128 bits).
const SALT_HEX_LEN: usize = 32;

/// The most specific principal of a request (user > key > client IP).
/// Used to key per-principal state such as tool definition pins.
#[allow(dead_code)]
pub(crate) fn principal(source: &Source) -> String {
    match (&source.key_id, &source.user_id) {
        (key, Some(user)) => format!("user:{}:{user}", key.as_deref().unwrap_or("-")),
        (Some(key), None) => format!("key:{key}"),
        (None, None) => format!("ip:{}", source.client_ip),
    }
}

/// Derives `cache_salt` values for one isolation mode.
pub(crate) struct CacheSalter {
    mode: CacheIsolation,
    key: Vec<u8>,
}

impl CacheSalter {
    /// `secret == None` generates a random 256-bit key.
    pub(crate) fn new(mode: CacheIsolation, secret: Option<&str>) -> Self {
        let key = match secret {
            Some(s) => s.as_bytes().to_vec(),
            None if mode == CacheIsolation::Off => Vec::new(),
            None => {
                let mut k = vec![0u8; 32];
                rand::rng().fill_bytes(&mut k);
                k
            }
        };
        Self { mode, key }
    }

    /// The cache domain of a request, or `None` when isolation is off.
    fn domain(&self, source: &Source) -> Option<String> {
        let by_key = || match &source.key_id {
            Some(k) => format!("key:{k}"),
            None => format!("ip:{}", source.client_ip),
        };
        match self.mode {
            CacheIsolation::Off => None,
            CacheIsolation::PerKey => Some(by_key()),
            CacheIsolation::PerUser => Some(match &source.user_id {
                Some(u) => format!("{}|user:{u}", by_key()),
                None => by_key(),
            }),
        }
    }

    /// `hex(HMAC-SHA256(key, domain))[..32]`, or `None` when off.
    pub(crate) fn salt(&self, source: &Source) -> Option<String> {
        let domain = self.domain(source)?;
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).ok()?;
        mac.update(domain.as_bytes());
        let mut hex = hex::encode(mac.finalize().into_bytes());
        hex.truncate(SALT_HEX_LEN);
        Some(hex)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn src(key: Option<&str>, user: Option<&str>, ip: u8) -> Source {
        let mut s = Source::from_peer(IpAddr::V4(Ipv4Addr::new(10, 0, 0, ip)));
        s.key_id = key.map(str::to_string);
        s.user_id = user.map(str::to_string);
        s
    }

    #[test]
    fn off_has_no_salt() {
        let s = CacheSalter::new(CacheIsolation::Off, None);
        assert_eq!(s.salt(&src(Some("a"), None, 1)), None);
    }

    #[test]
    fn per_key_salts() {
        let s = CacheSalter::new(CacheIsolation::PerKey, Some("0123456789abcdef"));
        let a1 = s.salt(&src(Some("a"), Some("u1"), 1)).unwrap();
        let a2 = s.salt(&src(Some("a"), Some("u2"), 2)).unwrap();
        let b = s.salt(&src(Some("b"), None, 1)).unwrap();
        assert_eq!(a1.len(), 32);
        assert!(a1.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(a1, a2, "same key shares a cache domain");
        assert_ne!(a1, b);
        // Matches the documented derivation.
        let mut mac = Hmac::<Sha256>::new_from_slice(b"0123456789abcdef").unwrap();
        mac.update(b"key:a");
        assert_eq!(a1, hex::encode(mac.finalize().into_bytes())[..32]);
        // Anonymous: per client IP.
        assert_ne!(s.salt(&src(None, None, 1)), s.salt(&src(None, None, 2)));
    }

    #[test]
    fn per_user_salts() {
        let s = CacheSalter::new(CacheIsolation::PerUser, Some("0123456789abcdef"));
        let u1 = s.salt(&src(Some("a"), Some("u1"), 1)).unwrap();
        let u2 = s.salt(&src(Some("a"), Some("u2"), 1)).unwrap();
        let other_key = s.salt(&src(Some("b"), Some("u1"), 1)).unwrap();
        let no_user = s.salt(&src(Some("a"), None, 1)).unwrap();
        assert_ne!(u1, u2);
        assert_ne!(u1, other_key);
        assert_ne!(u1, no_user);
        let per_key = CacheSalter::new(CacheIsolation::PerKey, Some("0123456789abcdef"));
        assert_eq!(Some(no_user), per_key.salt(&src(Some("a"), None, 1)));
    }

    #[test]
    fn generated_secrets_differ() {
        let a = CacheSalter::new(CacheIsolation::PerKey, None);
        let b = CacheSalter::new(CacheIsolation::PerKey, None);
        let s = src(Some("k"), None, 1);
        assert_ne!(a.salt(&s), b.salt(&s));
    }

    #[test]
    fn principals() {
        assert_eq!(principal(&src(Some("a"), None, 1)), "key:a");
        assert_eq!(principal(&src(Some("a"), Some("u"), 1)), "user:a:u");
        assert_eq!(principal(&src(None, None, 3)), "ip:10.0.0.3");
    }
}
