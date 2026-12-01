//! AES-256-GCM helpers for raw prompt storage and notify target secrets.

use std::path::Path;

use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

use crate::HistoryError;

/// Symmetric cipher with a 256-bit key. Cheap to clone.
#[derive(Clone)]
pub struct Cipher {
    inner: Aes256Gcm,
}

impl std::fmt::Debug for Cipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cipher(..)")
    }
}

impl Cipher {
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            inner: Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key)),
        }
    }

    /// Returns `(nonce_b64, ciphertext_b64)`.
    pub fn encrypt(&self, plain: &[u8], aad: &[u8]) -> Result<(String, String), HistoryError> {
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ct = self
            .inner
            .encrypt(&nonce, Payload { msg: plain, aad })
            .map_err(|_| HistoryError::Crypto("encryption failed".into()))?;
        Ok((B64.encode(nonce), B64.encode(ct)))
    }

    pub fn decrypt(
        &self,
        nonce_b64: &str,
        ct_b64: &str,
        aad: &[u8],
    ) -> Result<Vec<u8>, HistoryError> {
        let nonce = B64
            .decode(nonce_b64)
            .map_err(|_| HistoryError::Crypto("bad nonce".into()))?;
        if nonce.len() != 12 {
            return Err(HistoryError::Crypto("bad nonce length".into()));
        }
        let ct = B64
            .decode(ct_b64)
            .map_err(|_| HistoryError::Crypto("bad ciphertext".into()))?;
        self.inner
            .decrypt(Nonce::from_slice(&nonce), Payload { msg: &ct, aad })
            .map_err(|_| HistoryError::Crypto("decryption failed (wrong key or tampered)".into()))
    }

    /// Single-string form: `v1:<nonce>:<ct>`.
    pub fn seal_str(&self, plain: &str, aad: &[u8]) -> Result<String, HistoryError> {
        let (n, c) = self.encrypt(plain.as_bytes(), aad)?;
        Ok(format!("v1:{n}:{c}"))
    }

    pub fn open_str(&self, sealed: &str, aad: &[u8]) -> Result<String, HistoryError> {
        let rest = sealed
            .strip_prefix("v1:")
            .ok_or_else(|| HistoryError::Crypto("unknown secret format".into()))?;
        let (n, c) = rest
            .split_once(':')
            .ok_or_else(|| HistoryError::Crypto("malformed secret".into()))?;
        let bytes = self.decrypt(n, c, aad)?;
        String::from_utf8(bytes).map_err(|_| HistoryError::Crypto("secret is not UTF-8".into()))
    }
}

/// Reads a 256-bit key file: 32 raw bytes, 64 hex chars or base64 text.
pub fn load_key_file(path: &Path) -> Result<[u8; 32], HistoryError> {
    let bytes = std::fs::read(path).map_err(|e| {
        HistoryError::Config(format!("cannot read key file {}: {e}", path.display()))
    })?;
    parse_key(&bytes).ok_or_else(|| {
        HistoryError::Config(format!(
            "key file {} must contain 32 bytes (raw, hex or base64)",
            path.display()
        ))
    })
}

fn parse_key(bytes: &[u8]) -> Option<[u8; 32]> {
    if bytes.len() == 32 {
        return bytes.try_into().ok();
    }
    let text = std::str::from_utf8(bytes).ok()?.trim();
    if text.len() == 64 {
        if let Ok(v) = hex::decode(text) {
            return v.try_into().ok();
        }
    }
    B64.decode(text).ok()?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper() {
        let c = Cipher::new(&[7u8; 32]);
        let s = c.seal_str("hello", b"aad").unwrap();
        assert_eq!(c.open_str(&s, b"aad").unwrap(), "hello");
        assert!(c.open_str(&s, b"other").is_err());
        let other = Cipher::new(&[8u8; 32]);
        assert!(other.open_str(&s, b"aad").is_err());
    }

    #[test]
    fn key_formats() {
        assert!(parse_key(&[1u8; 32]).is_some());
        assert!(parse_key(hex::encode([2u8; 32]).as_bytes()).is_some());
        assert!(parse_key(B64.encode([3u8; 32]).as_bytes()).is_some());
        assert!(parse_key(b"short").is_none());
    }
}
