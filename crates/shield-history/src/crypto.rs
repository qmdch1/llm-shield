//! AES-256-GCM helpers for raw prompt storage and notify target secrets,
//! the HMAC key of the audit chain, and key-file handling (D85: key files
//! must not be group/world accessible; the chain key is generated with
//! mode 0600 on first run).

use std::io::Write;
use std::path::Path;

use hmac::{Hmac, Mac};
use sha2::Sha256;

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

/// HMAC-SHA256 key of the tamper-evident chains. Cheap to clone.
#[derive(Clone)]
pub struct ChainKey([u8; 32]);

impl std::fmt::Debug for ChainKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChainKey(..)")
    }
}

impl ChainKey {
    pub fn new(key: [u8; 32]) -> Self {
        Self(key)
    }

    /// Chain key derived from another 256-bit key (e.g. the raw-body
    /// encryption key) with domain separation, so one key file can serve both.
    pub fn derive_from(key: &[u8; 32]) -> Self {
        let mut m =
            <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
        m.update(b"shield.audit-chain.v1");
        Self(m.finalize().into_bytes().into())
    }

    /// AES-256-GCM cipher for notify target secrets, derived from the chain
    /// key with its own domain separation (used when no raw-body
    /// encryption key is configured).
    pub fn derive_secret_cipher(&self) -> Cipher {
        let mut m = self.mac();
        m.update(b"shield.notify-secret.v1");
        let key: [u8; 32] = m.finalize().into_bytes().into();
        Cipher::new(&key)
    }

    /// A fresh random key (in-memory databases and tests).
    pub fn random() -> Self {
        Self(random_key())
    }

    fn mac(&self) -> Hmac<Sha256> {
        <Hmac<Sha256> as Mac>::new_from_slice(&self.0).expect("HMAC accepts any key length")
    }

    /// `hex(HMAC-SHA256(key, part0 || 0x1f || part1 || ...))`.
    pub fn sign(&self, parts: &[&[u8]]) -> String {
        let mut m = self.mac();
        for (i, p) in parts.iter().enumerate() {
            if i > 0 {
                m.update(&[0x1f]);
            }
            m.update(p);
        }
        hex::encode(m.finalize().into_bytes())
    }

    /// Constant-time check of a [`Self::sign`] value.
    pub fn verify(&self, parts: &[&[u8]], sig_hex: &str) -> bool {
        let Ok(sig) = hex::decode(sig_hex) else {
            return false;
        };
        let mut m = self.mac();
        for (i, p) in parts.iter().enumerate() {
            if i > 0 {
                m.update(&[0x1f]);
            }
            m.update(p);
        }
        m.verify_slice(&sig).is_ok()
    }
}

fn random_key() -> [u8; 32] {
    Aes256Gcm::generate_key(OsRng).into()
}

/// Refuses key files that are readable or writable by group/others (unix).
pub fn check_key_file_permissions(path: &Path) -> Result<(), HistoryError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path).map_err(|e| {
            HistoryError::Config(format!("cannot stat key file {}: {e}", path.display()))
        })?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(HistoryError::Config(format!(
                "key file {} has mode {mode:o}; it must not be accessible by group/others (chmod 600)",
                path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Loads a 256-bit key file, or creates one with a random key (mode 0600,
/// never overwriting an existing file) when it does not exist.
pub fn load_or_create_key_file(path: &Path) -> Result<[u8; 32], HistoryError> {
    if path.exists() {
        return load_key_file(path);
    }
    let key = random_key();
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = match opts.open(path) {
        Ok(f) => f,
        // Lost a creation race: use whatever the winner wrote.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return load_key_file(path),
        Err(e) => {
            return Err(HistoryError::Config(format!(
                "cannot create key file {}: {e}",
                path.display()
            )))
        }
    };
    f.write_all(hex::encode(key).as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|e| {
            HistoryError::Config(format!("cannot write key file {}: {e}", path.display()))
        })?;
    tracing::warn!(path = %path.display(), "generated a new audit chain key; back it up and keep it off the database host if possible");
    check_key_file_permissions(path)?;
    Ok(key)
}

/// Reads a 256-bit key file: 32 raw bytes, 64 hex chars or base64 text.
/// The file must not be group/world accessible (D85).
pub fn load_key_file(path: &Path) -> Result<[u8; 32], HistoryError> {
    check_key_file_permissions(path)?;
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
    fn chain_key_sign_verify() {
        let k = ChainKey::new([1u8; 32]);
        let s = k.sign(&[b"a", b"bc"]);
        assert!(k.verify(&[b"a", b"bc"], &s));
        // Part boundaries matter.
        assert!(!k.verify(&[b"ab", b"c"], &s));
        assert!(!ChainKey::new([2u8; 32]).verify(&[b"a", b"bc"], &s));
        assert!(!k.verify(&[b"a", b"bc"], "zz"));
    }

    #[cfg(unix)]
    #[test]
    fn key_file_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("chain.key");
        let k1 = load_or_create_key_file(&p).unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(load_or_create_key_file(&p).unwrap(), k1);
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_key_file(&p).unwrap_err().to_string();
        assert!(err.contains("chmod 600"), "{err}");
        assert!(load_or_create_key_file(&p).is_err());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(load_key_file(&p).is_err());
    }

    #[test]
    fn key_formats() {
        assert!(parse_key(&[1u8; 32]).is_some());
        assert!(parse_key(hex::encode([2u8; 32]).as_bytes()).is_some());
        assert!(parse_key(B64.encode([3u8; 32]).as_bytes()).is_some());
        assert!(parse_key(b"short").is_none());
    }
}
