//! Time-based one-time codes (RFC 6238 TOTP on RFC 4226 HOTP): HMAC-SHA1,
//! 6 digits, 30 s steps, the second factor of admin tokens
//! (`admin.tokens[].totp_secret_file`).
//!
//! The same code serves the admin API (verification) and the `shield totp`
//! command (secret generation, the current code). Secrets are RFC 4648
//! base32 text in a file of their own; [`load_secret_file`] applies the
//! key file rule of the audit chain keys: a file that group or others can
//! write (or that another non-root user owns and can write) is refused, a
//! file they can read is accepted with a warning (once per path).
//!
//! Nothing here logs a secret or a code; [`TotpSecret`]'s `Debug` is
//! redacted.

use std::path::Path;

use ring::hmac;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Seconds per step (RFC 6238 `X`).
pub const STEP_SECS: u64 = 30;
/// Digits of a code.
pub const DIGITS: usize = 6;
/// Steps accepted on either side of the current one (clock skew).
pub const WINDOW: u64 = 1;
/// Shortest accepted secret (decoded): 128 bits.
pub const MIN_SECRET_BYTES: usize = 16;
/// Longest accepted secret (decoded).
pub const MAX_SECRET_BYTES: usize = 128;
/// Size of the secrets `shield totp new` generates: 160 bits, the length
/// RFC 4226 recommends and authenticator apps expect.
pub const GENERATED_SECRET_BYTES: usize = 20;
/// Largest secret file read.
const MAX_FILE_BYTES: u64 = 4096;

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// A TOTP secret (the decoded key bytes). `Debug` never shows it.
#[derive(Clone)]
pub struct TotpSecret {
    key: hmac::Key,
    /// SHA-256 over a label and the key: tells two secrets apart without
    /// keeping a second copy of the key around in comparisons.
    fingerprint: [u8; 32],
}

impl std::fmt::Debug for TotpSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TotpSecret(<redacted>)")
    }
}

impl TotpSecret {
    /// From the key bytes: [`MIN_SECRET_BYTES`] ..= [`MAX_SECRET_BYTES`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < MIN_SECRET_BYTES {
            return Err(format!(
                "the secret is {} bytes long; at least {MIN_SECRET_BYTES} bytes ({} base32 \
                 characters) are required (`shield totp new` writes {GENERATED_SECRET_BYTES})",
                bytes.len(),
                MIN_SECRET_BYTES.div_ceil(5) * 8
            ));
        }
        if bytes.len() > MAX_SECRET_BYTES {
            return Err(format!(
                "the secret is {} bytes long; at most {MAX_SECRET_BYTES} bytes are accepted",
                bytes.len()
            ));
        }
        let mut h = Sha256::new();
        h.update(b"shield-admin-totp-secret\0");
        h.update(bytes);
        Ok(Self {
            key: hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, bytes),
            fingerprint: h.finalize().into(),
        })
    }

    /// From base32 text (RFC 4648; padding, white space and lower case
    /// are accepted).
    pub fn from_base32(text: &str) -> Result<Self, String> {
        Self::from_bytes(&base32_decode(text)?)
    }

    /// Identifies the secret (SHA-256 based, not reversible): changes
    /// when the secret changes.
    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    /// The HOTP value (RFC 4226) for `counter`, `DIGITS` digits.
    fn hotp(&self, counter: u64) -> u32 {
        let tag = hmac::sign(&self.key, &counter.to_be_bytes());
        let mac = tag.as_ref();
        let offset = usize::from(mac[mac.len() - 1] & 0x0f);
        let bin = (u32::from(mac[offset]) & 0x7f) << 24
            | u32::from(mac[offset + 1]) << 16
            | u32::from(mac[offset + 2]) << 8
            | u32::from(mac[offset + 3]);
        bin % 10u32.pow(DIGITS as u32)
    }

    /// The code of step `step` as `DIGITS` ASCII digits.
    fn code_bytes(&self, step: u64) -> [u8; DIGITS] {
        let mut v = self.hotp(step);
        let mut out = [b'0'; DIGITS];
        for d in out.iter_mut().rev() {
            *d = b'0' + (v % 10) as u8;
            v /= 10;
        }
        out
    }

    /// The code of step `step` (zero padded).
    pub fn code_at_step(&self, step: u64) -> String {
        String::from_utf8_lossy(&self.code_bytes(step)).into_owned()
    }

    /// The code at unix time `unix_secs` (zero padded).
    pub fn code_at(&self, unix_secs: u64) -> String {
        self.code_at_step(step_of(unix_secs))
    }

    /// The step `code` belongs to when it is the code of the current step
    /// at `unix_secs` or of one of the [`WINDOW`] steps either side; the
    /// latest such step when several match. `None`: not a code of this
    /// secret in the window, or not `DIGITS` ASCII digits. Every step of
    /// the window is compared, in constant time.
    pub fn verify(&self, code: &str, unix_secs: u64) -> Option<u64> {
        self.verify_with_window(code, unix_secs, WINDOW)
    }

    /// [`TotpSecret::verify`] with another window.
    pub fn verify_with_window(&self, code: &str, unix_secs: u64, window: u64) -> Option<u64> {
        let given = parse_code(code)?;
        let cur = step_of(unix_secs);
        let mut found = None;
        for step in cur.saturating_sub(window)..=cur.saturating_add(window) {
            if bool::from(self.code_bytes(step).ct_eq(&given)) {
                found = Some(step);
            }
        }
        found
    }
}

/// The step of unix time `unix_secs`.
pub fn step_of(unix_secs: u64) -> u64 {
    unix_secs / STEP_SECS
}

/// `code` as `DIGITS` ASCII digits (surrounding white space ignored).
pub fn parse_code(code: &str) -> Option<[u8; DIGITS]> {
    let code = code.trim();
    if code.len() != DIGITS || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    code.as_bytes().try_into().ok()
}

/// RFC 4648 base32 without padding, upper case.
pub fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buf: u64 = 0;
    let mut bits = 0u32;
    for &b in bytes {
        buf = (buf << 8) | u64::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buf >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buf << (5 - bits)) & 31) as usize]));
    }
    out
}

/// RFC 4648 base32. Accepted: upper or lower case, ASCII white space
/// anywhere, `=` padding at the end (or none). Refused: other characters,
/// padding in the middle, lengths no encoder produces.
pub fn base32_decode(text: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let mut buf: u64 = 0;
    let mut bits = 0u32;
    let mut chars = 0usize;
    let mut padding = false;
    for c in text.bytes() {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == b'=' {
            padding = true;
            continue;
        }
        if padding {
            return Err("base32: '=' padding may only appear at the end".into());
        }
        let v = match c.to_ascii_uppercase() {
            u @ b'A'..=b'Z' => u - b'A',
            d @ b'2'..=b'7' => d - b'2' + 26,
            _ => {
                return Err(
                    "not base32 (RFC 4648: letters A-Z and digits 2-7; padding '=' and spaces \
                     are allowed)"
                        .into(),
                )
            }
        };
        chars += 1;
        buf = (buf << 5) | u64::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    if matches!(chars % 8, 1 | 3 | 6) {
        return Err(format!(
            "base32: {chars} characters is not a valid length (a character is missing or extra)"
        ));
    }
    Ok(out)
}

/// A new random secret of [`GENERATED_SECRET_BYTES`] bytes (the operating
/// system's random number generator).
pub fn generate_secret() -> Result<Vec<u8>, String> {
    use ring::rand::SecureRandom;
    let mut b = vec![0u8; GENERATED_SECRET_BYTES];
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| "the operating system's random number generator failed".to_string())?;
    Ok(b)
}

/// The `otpauth://totp/...` URI authenticator apps import (also as a QR
/// code): label `issuer:account`, SHA1, 6 digits, 30 s.
pub fn otpauth_uri(issuer: &str, account: &str, secret_base32: &str) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={secret_base32}&issuer={}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECS}",
        percent_encode(issuer),
        percent_encode(account),
        percent_encode(issuer),
    )
}

/// RFC 3986 percent encoding of everything but unreserved characters.
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Reads a TOTP secret file: base32 text (see [`base32_decode`]) of at
/// least [`MIN_SECRET_BYTES`] bytes. Mode and owner (unix) follow the
/// rule of the audit chain key files: writable by group or others, or
/// owned by another non-root user who can write it, is refused; readable
/// by group or others is accepted with a warning (once per path). The
/// error never contains the file's content.
pub fn load_secret_file(path: &Path) -> Result<TotpSecret, String> {
    check_secret_file_permissions(path)?;
    let meta =
        std::fs::metadata(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(format!(
            "{} is {} bytes long; a TOTP secret file holds one base32 line",
            path.display(),
            meta.len()
        ));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let text =
        std::str::from_utf8(&bytes).map_err(|_| format!("{}: not base32 text", path.display()))?;
    if text.trim().is_empty() {
        return Err(format!("{} is empty", path.display()));
    }
    TotpSecret::from_base32(text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Writes a new secret file (base32 and a newline), mode 0600 on unix.
/// Never replaces an existing file.
pub fn write_secret_file(path: &Path, secret: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "{} already exists; it is not overwritten (remove it first, or choose another \
                 file)",
                path.display()
            )
        } else {
            format!("cannot create {}: {e}", path.display())
        }
    })?;
    let mut text = base32_encode(secret);
    text.push('\n');
    f.write_all(text.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Mode and owner of a secret file (unix); see [`load_secret_file`].
fn check_secret_file_permissions(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta =
            std::fs::metadata(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o022 != 0 {
            return Err(format!(
                "{} has mode {mode:o}: it is writable by group/others, so anyone in that group \
                 could replace the second factor of this token (chmod 600)",
                path.display()
            ));
        }
        let me = rustix::process::geteuid().as_raw();
        let owner = meta.uid();
        if owner != me && owner != 0 && mode & 0o200 != 0 {
            return Err(format!(
                "{} is owned by uid {owner} (not this process' uid {me} or root) and writable by \
                 its owner, who could replace the second factor (chown it or chmod 400)",
                path.display()
            ));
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
            "TOTP secret file is readable by group/others; anyone who can read it can generate \
             the token's one-time codes (chmod 600 or 400 recommended)"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 appendix B, SHA-1 (the ASCII secret `12345678901234567890`),
    /// last 6 of the 8 digits.
    #[test]
    fn rfc6238_test_vectors() {
        let s = TotpSecret::from_bytes(b"12345678901234567890").unwrap();
        for (t, want) in [
            (59u64, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ] {
            assert_eq!(s.code_at(t), want, "t={t}");
            assert_eq!(s.verify(want, t), Some(step_of(t)), "t={t}");
        }
    }

    /// RFC 4226 appendix D (HOTP, the same secret).
    #[test]
    fn rfc4226_hotp_values() {
        let s = TotpSecret::from_bytes(b"12345678901234567890").unwrap();
        let want = [
            755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489,
        ];
        for (c, w) in want.iter().enumerate() {
            assert_eq!(s.hotp(c as u64), *w, "counter {c}");
        }
    }

    #[test]
    fn window_is_one_step_either_side() {
        let s = TotpSecret::from_bytes(b"12345678901234567890").unwrap();
        let t = 1_000_000_020u64; // inside a step
        let cur = step_of(t);
        assert_eq!(s.verify(&s.code_at_step(cur), t), Some(cur));
        assert_eq!(s.verify(&s.code_at_step(cur - 1), t), Some(cur - 1));
        assert_eq!(s.verify(&s.code_at_step(cur + 1), t), Some(cur + 1));
        assert_eq!(s.verify(&s.code_at_step(cur - 2), t), None);
        assert_eq!(s.verify(&s.code_at_step(cur + 2), t), None);
        assert_eq!(
            s.verify_with_window(&s.code_at_step(cur - 2), t, 2),
            Some(cur - 2)
        );
        // At the epoch there is no step before.
        assert_eq!(s.verify(&s.code_at_step(0), 0), Some(0));
        assert_eq!(s.verify(&s.code_at_step(1), 0), Some(1));
        // Surrounding white space is accepted, anything else is not a code.
        let c = s.code_at_step(cur);
        assert_eq!(s.verify(&format!(" {c}\n"), t), Some(cur));
        for bad in ["", "12345", "1234567", "12345a", "١٢٣٤٥٦", "12 345"] {
            assert_eq!(parse_code(bad), None, "{bad:?}");
            assert_eq!(s.verify(bad, t), None, "{bad:?}");
        }
    }

    #[test]
    fn base32_round_trip_and_leniency() {
        for n in 0..=40 {
            let bytes: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            let enc = base32_encode(&bytes);
            assert_eq!(base32_decode(&enc).unwrap(), bytes, "{n}");
            assert_eq!(base32_decode(&enc.to_lowercase()).unwrap(), bytes);
        }
        // RFC 4648 section 10.
        for (plain, enc) in [
            ("", ""),
            ("f", "MY======"),
            ("fo", "MZXQ===="),
            ("foo", "MZXW6==="),
            ("foob", "MZXW6YQ="),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI======"),
        ] {
            assert_eq!(base32_decode(enc).unwrap(), plain.as_bytes(), "{enc}");
            assert_eq!(base32_encode(plain.as_bytes()), enc.trim_end_matches('='));
        }
        // As authenticator apps show it: groups, lower case, a newline.
        assert_eq!(base32_decode("mzxw 6ytb oi\n").unwrap(), b"foobar".to_vec());
        for bad in ["MZXW6YT1", "MZ=XW", "MZXW6YTB!", "M", "MZX", "MZXW6Y"] {
            assert!(base32_decode(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn short_and_long_secrets_are_refused() {
        assert!(TotpSecret::from_bytes(&[7u8; 15]).is_err());
        assert!(TotpSecret::from_bytes(&[7u8; 16]).is_ok());
        assert!(TotpSecret::from_bytes(&[7u8; 129]).is_err());
        let err = TotpSecret::from_base32("MZXW6YTBOI").unwrap_err();
        assert!(err.contains("at least 16 bytes"), "{err}");
    }

    #[test]
    fn debug_is_redacted_and_fingerprints_differ() {
        let a = TotpSecret::from_bytes(&[1u8; 20]).unwrap();
        let b = TotpSecret::from_bytes(&[2u8; 20]).unwrap();
        assert_eq!(format!("{a:?}"), "TotpSecret(<redacted>)");
        assert_ne!(a.fingerprint(), b.fingerprint());
        assert_eq!(
            a.fingerprint(),
            TotpSecret::from_bytes(&[1u8; 20]).unwrap().fingerprint()
        );
    }

    #[test]
    fn generated_secrets_and_uri() {
        let a = generate_secret().unwrap();
        let b = generate_secret().unwrap();
        assert_eq!(a.len(), GENERATED_SECRET_BYTES);
        assert_ne!(a, b);
        let enc = base32_encode(&a);
        assert_eq!(enc.len(), 32);
        assert!(TotpSecret::from_base32(&enc).is_ok());
        assert_eq!(
            otpauth_uri("LLM Shield", "kim@corp", "JBSWY3DPEHPK3PXP"),
            "otpauth://totp/LLM%20Shield:kim%40corp?secret=JBSWY3DPEHPK3PXP&issuer=LLM%20Shield\
             &algorithm=SHA1&digits=6&period=30"
        );
    }

    #[cfg(unix)]
    #[test]
    fn secret_files_mode_and_content() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("kim.totp");
        let secret = generate_secret().unwrap();
        write_secret_file(&p, &secret).unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let loaded = load_secret_file(&p).unwrap();
        assert_eq!(
            loaded.fingerprint(),
            TotpSecret::from_bytes(&secret).unwrap().fingerprint()
        );
        // Never overwritten.
        let err = write_secret_file(&p, &secret).unwrap_err();
        assert!(err.contains("already exists"), "{err}");
        // Readable by group/others: accepted (warned).
        for m in [0o640, 0o644, 0o400, 0o440] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(m)).unwrap();
            assert!(load_secret_file(&p).is_ok(), "{m:o}");
        }
        // Writable by group/others: refused.
        for m in [0o660, 0o606, 0o666, 0o620] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(m)).unwrap();
            let err = load_secret_file(&p).unwrap_err();
            assert!(err.contains("writable"), "{m:o}: {err}");
        }
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        // Content problems, never echoing the content.
        for (text, want) in [
            ("", "empty"),
            ("\n  \n", "empty"),
            ("NOT-BASE32!!", "not base32"),
            ("MZXW6YTBOI", "at least 16 bytes"),
        ] {
            let q = dir.path().join(format!("bad{}.totp", want.len()));
            let _ = std::fs::remove_file(&q);
            std::fs::write(&q, text).unwrap();
            std::fs::set_permissions(&q, std::fs::Permissions::from_mode(0o600)).unwrap();
            let err = load_secret_file(&q).unwrap_err();
            assert!(err.contains(want), "{text:?}: {err}");
            assert!(
                text.trim().is_empty() || !err.contains(text.trim()),
                "{err}"
            );
        }
        let err = load_secret_file(&dir.path().join("missing.totp")).unwrap_err();
        assert!(err.contains("cannot read"), "{err}");
        let err = load_secret_file(dir.path()).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
    }
}
