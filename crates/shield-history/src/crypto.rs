//! AES-256-GCM helpers for raw prompt storage and notify target secrets,
//! the HMAC key of the audit chain, and key-file handling (D85: key files
//! must not be group/world accessible; the chain key is generated with
//! mode 0600 on first run).

use std::path::Path;

use hmac::{Hmac, Mac};
use sha2::Sha256;

use aes_gcm::aead::{Aead, Generate, KeyInit, Nonce, Payload};
use aes_gcm::{Aes256Gcm, Key};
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
            inner: Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key)),
        }
    }

    /// Returns `(nonce_b64, ciphertext_b64)`.
    pub fn encrypt(&self, plain: &[u8], aad: &[u8]) -> Result<(String, String), HistoryError> {
        // 96-bit random nonce straight from the OS CSPRNG (getrandom); a
        // failure is an error, never a weaker fallback.
        let nonce = Nonce::<Aes256Gcm>::try_generate().map_err(os_rng_error)?;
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
        let nonce = <&Nonce<Aes256Gcm>>::try_from(nonce.as_slice())
            .map_err(|_| HistoryError::Crypto("bad nonce length".into()))?;
        let ct = B64
            .decode(ct_b64)
            .map_err(|_| HistoryError::Crypto("bad ciphertext".into()))?;
        self.inner
            .decrypt(nonce, Payload { msg: &ct, aad })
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
            <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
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

    /// A fresh random key from the OS CSPRNG (in-memory databases and tests).
    pub fn random() -> Result<Self, HistoryError> {
        random_key().map(Self)
    }

    fn mac(&self) -> Hmac<Sha256> {
        <Hmac<Sha256> as KeyInit>::new_from_slice(&self.0).expect("HMAC accepts any key length")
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

/// A 256-bit key straight from the OS CSPRNG (getrandom). An RNG failure is
/// reported, never replaced by a weaker source.
fn random_key() -> Result<[u8; 32], HistoryError> {
    Key::<Aes256Gcm>::try_generate()
        .map(Into::into)
        .map_err(os_rng_error)
}

fn os_rng_error(e: impl std::fmt::Display) -> HistoryError {
    HistoryError::Crypto(format!("OS random number generator failed: {e}"))
}

/// Checks a key file's mode and owner (unix).
///
/// Refused (error): writable by group or others, or owned by another
/// non-root user who can write it. Whoever can replace the key can forge
/// chain rows and checkpoints that verify after the next restart.
///
/// Accepted with a warning: readable by group or others (e.g. 0640 / 0644
/// Kubernetes secret mounts). Reading the key lets someone forge rows too,
/// so 0600 / 0400 stays the recommendation, but refusing such files took
/// the whole history (and before that the proxy) down on common setups.
pub fn check_key_file_permissions(path: &Path) -> Result<(), HistoryError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = std::fs::metadata(path).map_err(|e| {
            HistoryError::Config(format!("cannot stat key file {}: {e}", path.display()))
        })?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o022 != 0 {
            return Err(HistoryError::Config(format!(
                "key file {} has mode {mode:o}: it is writable by group/others, so anyone in \
                 that group could replace the key and forge audit rows (chmod 600)",
                path.display()
            )));
        }
        let me = rustix::process::geteuid().as_raw();
        let owner = meta.uid();
        if owner != me && owner != 0 && mode & 0o200 != 0 {
            return Err(HistoryError::Config(format!(
                "key file {} is owned by uid {owner} (not this process' uid {me} or root) and \
                 writable by its owner, who could replace the key (chown it or chmod 400)",
                path.display()
            )));
        }
        if mode & 0o044 != 0 {
            warn_readable_once(path, mode);
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(unix)]
fn warn_readable_once(path: &Path, mode: u32) {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};
    static WARNED: OnceLock<Mutex<HashSet<std::path::PathBuf>>> = OnceLock::new();
    let set = WARNED.get_or_init(|| Mutex::new(HashSet::new()));
    let mut g = set.lock().unwrap_or_else(|e| e.into_inner());
    if g.insert(path.to_path_buf()) {
        tracing::warn!(
            path = %path.display(),
            mode = format!("{mode:o}"),
            "key file is readable by group/others; anyone who can read it can forge audit rows \
             (chmod 600 or 400 recommended)"
        );
    }
}

/// State of a chain key file at start-up.
#[derive(Debug)]
pub(crate) enum KeyFileState {
    /// Read an existing key.
    Loaded([u8; 32]),
    /// No file existed; a new key was written.
    Created([u8; 32]),
    /// The file exists but does not hold a key (empty, truncated, garbage).
    Invalid(String),
}

/// Loads the chain key file or creates it (atomically, mode 0600, never
/// overwriting a file another process created meanwhile). A file that
/// exists but does not parse is reported as [`KeyFileState::Invalid`] so
/// the caller can decide whether replacing it is safe. Permission problems
/// (see [`check_key_file_permissions`]) and I/O errors are errors.
pub(crate) fn load_or_create_chain_key(path: &Path) -> Result<KeyFileState, HistoryError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {
            check_key_file_permissions(path)?;
            let bytes = std::fs::read(path).map_err(|e| {
                HistoryError::Config(format!("cannot read key file {}: {e}", path.display()))
            })?;
            Ok(match parse_key(&bytes) {
                Some(k) => KeyFileState::Loaded(k),
                None => KeyFileState::Invalid(format!(
                    "key file {} is {} and does not hold a 32-byte key (raw, hex or base64)",
                    path.display(),
                    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
                        "empty".to_string()
                    } else {
                        format!("{} bytes long", bytes.len())
                    }
                )),
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = random_key()?;
            match crate::fsutil::write_atomic(path, hex::encode(key).as_bytes(), false) {
                Ok(()) => {
                    tracing::warn!(path = %path.display(), "generated a new audit chain key; back it up and keep it off the database host if possible");
                    Ok(KeyFileState::Created(key))
                }
                // Lost a creation race: use whatever the winner wrote.
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    load_or_create_chain_key(path)
                }
                Err(e) => Err(HistoryError::Config(format!(
                    "cannot create key file {}: {e}",
                    path.display()
                ))),
            }
        }
        Err(e) => Err(HistoryError::Config(format!(
            "cannot stat key file {}: {e}",
            path.display()
        ))),
    }
}

/// Atomically replaces a chain key file that holds no usable key with a new
/// random key. Only call this when nothing was chained with the old key.
pub(crate) fn replace_chain_key(path: &Path) -> Result<[u8; 32], HistoryError> {
    let key = random_key()?;
    crate::fsutil::write_atomic(path, hex::encode(key).as_bytes(), true).map_err(|e| {
        HistoryError::Config(format!("cannot replace key file {}: {e}", path.display()))
    })?;
    tracing::warn!(path = %path.display(), "replaced an empty/corrupt audit chain key file with a new key (the database held no chained rows); back it up");
    Ok(key)
}

/// Loads a 256-bit key file, or creates one with a random key (mode 0600,
/// written atomically, never overwriting an existing file) when it does
/// not exist.
pub fn load_or_create_key_file(path: &Path) -> Result<[u8; 32], HistoryError> {
    match load_or_create_chain_key(path)? {
        KeyFileState::Loaded(k) | KeyFileState::Created(k) => Ok(k),
        KeyFileState::Invalid(msg) => Err(HistoryError::Config(msg)),
    }
}

/// Reads a 256-bit key file: 32 raw bytes, 64 hex chars or base64 text.
/// See [`check_key_file_permissions`] for the mode / owner rules (D85).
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

    /// Values produced with the previous crate generation (sha2 0.10.9,
    /// hmac 0.12.1, aes-gcm 0.10.3, base64 0.22.1): crate upgrades must keep
    /// chain signatures, derived keys and sealed secrets byte-identical.
    #[test]
    fn known_answers_from_previous_crate_versions() {
        let k = ChainKey::derive_from(&[0x11; 32]);
        assert_eq!(
            hex::encode(k.0),
            "ab8f8b0653f69cf61b2239942808dad4aacad08d91ba73de6e7a0d2e1893ccb5"
        );
        assert_eq!(
            k.sign(&[b"a", b"bc"]),
            "9e8e5801a19006ec2eaecf28d1a8d3280ace3c0eca74819e63821e5e538a7de4"
        );
        let c = k.derive_secret_cipher();
        let sealed = "v1:AAECAwQFBgcICQoL:A4oprETwE9lkqJsnAgd9vuI3hq91BP1fvq6f";
        assert_eq!(
            c.open_str(sealed, b"notify-target:1").unwrap(),
            "hook-secret"
        );
        assert!(c.open_str(sealed, b"notify-target:2").is_err());
    }

    #[test]
    fn nonce_is_96_bits_fresh_and_other_lengths_are_refused() {
        let c = Cipher::new(&[7u8; 32]);
        let (n, ct) = c.encrypt(b"x", b"").unwrap();
        assert_eq!(B64.decode(&n).unwrap().len(), 12);
        assert_ne!(c.encrypt(b"x", b"").unwrap().0, n);
        assert_eq!(c.decrypt(&n, &ct, b"").unwrap(), b"x");
        for len in [0usize, 11, 13, 16] {
            let err = c
                .decrypt(&B64.encode(vec![0u8; len]), &ct, b"")
                .unwrap_err();
            assert!(err.to_string().contains("bad nonce length"), "{len}: {err}");
        }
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
        // Group/world readable (Kubernetes secret mounts): accepted, warned.
        for m in [0o640, 0o644, 0o400, 0o440] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(m)).unwrap();
            assert_eq!(load_key_file(&p).unwrap(), k1, "{m:o}");
        }
        // Writable by group/others: refused.
        for m in [0o660, 0o606, 0o666, 0o620] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(m)).unwrap();
            let err = load_key_file(&p).unwrap_err().to_string();
            assert!(err.contains("writable"), "{m:o}: {err}");
            assert!(load_or_create_key_file(&p).is_err());
        }
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn empty_or_partial_key_file_is_reported_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("chain.key");
        crate::fsutil::write_atomic(&p, b"", false).unwrap();
        assert!(matches!(
            load_or_create_chain_key(&p).unwrap(),
            KeyFileState::Invalid(m) if m.contains("empty")
        ));
        crate::fsutil::write_atomic(&p, b"0123abcd", true).unwrap();
        assert!(matches!(
            load_or_create_chain_key(&p).unwrap(),
            KeyFileState::Invalid(_)
        ));
        let k = replace_chain_key(&p).unwrap();
        assert!(matches!(load_or_create_chain_key(&p).unwrap(), KeyFileState::Loaded(x) if x == k));
        // Missing parent directories are created.
        let nested = dir.path().join("a/b/chain.key");
        assert!(matches!(
            load_or_create_chain_key(&nested).unwrap(),
            KeyFileState::Created(_)
        ));
    }

    #[test]
    fn key_formats() {
        assert!(parse_key(&[1u8; 32]).is_some());
        assert!(parse_key(hex::encode([2u8; 32]).as_bytes()).is_some());
        assert!(parse_key(B64.encode([3u8; 32]).as_bytes()).is_some());
        assert!(parse_key(b"short").is_none());
    }
}
