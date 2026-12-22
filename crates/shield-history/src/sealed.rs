//! Sealed state files: small JSON documents kept next to the history
//! database (the halt record, ...) whose bytes are authenticated, so that a
//! file that was edited, truncated, replaced by an older copy's body or
//! written without the key is refused instead of trusted.
//!
//! Layout, byte for byte:
//! `{"version":1,"saved":<unix seconds>,"key":"<16 hex>","body":<JSON>,"mac":"<64 hex>"}`.
//! The MAC is HMAC-SHA256 over every byte before `,"mac"`, keyed with a key
//! derived from a base key (a 32-byte key file) under a label of its own
//! ([`SealKey::derive`]): one label per kind of file, so a file of one kind
//! can never be passed off as another, and the base key itself never
//! authenticates anything directly. `key` is the fingerprint of that key
//! ([`SealKey::fingerprint`], which reveals nothing of it): a file whose
//! MAC fails is reported as sealed with another key when its fingerprint
//! differs (files written before it was added have none).
//!
//! Reading ([`load`]) refuses anything but a regular file that group and
//! others cannot write, a file over the size cap, a file without a valid
//! MAC and one saved more than [`MAX_CLOCK_SKEW_S`] in the future. On Unix
//! the file is opened without following a link and without waiting (a
//! FIFO in its place cannot hang a start), and what was opened is checked.
//! The caller decides what a refusal means (the halt record fails closed)
//! and can keep the refused file for inspection with [`set_aside`] or
//! [`copy_aside`].
//!
//! Writing ([`store`]) is atomic: a new 0600 temp file
//! `<file>.<uuid>.tmp` in the same directory, written, synced and renamed
//! over the target (a symlink there is replaced, never followed), then the
//! directory is synced so that the rename survives a crash.
//! [`sweep_stale_tmp`] removes temp files a crash left behind.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use hmac::{Hmac, KeyInit, Mac};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;
use sha2::Sha256;
use uuid::Uuid;

/// Format version written and read.
const VERSION: u64 = 1;
/// Between the signed part and the hex MAC.
const MAC_FIELD: &[u8] = br#","mac":""#;
/// End of the file.
const END: &[u8] = br#""}"#;
const TRAILER_LEN: usize = MAC_FIELD.len() + 64 + END.len();
/// A file saved further in the future than this is refused (a copy
/// prepared to win over later saves).
pub const MAX_CLOCK_SKEW_S: u64 = 300;
/// Refused files are renamed to `<file>.rejected.<unix time>`.
const REJECTED_SUFFIX: &str = ".rejected";

/// The key that authenticates one kind of sealed file.
#[derive(Clone)]
pub struct SealKey(Hmac<Sha256>);

impl std::fmt::Debug for SealKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SealKey(..)")
    }
}

impl SealKey {
    /// Derives the key of the files labelled `label` from `base`.
    pub fn derive(base: &[u8; 32], label: &str) -> Self {
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(base)
            .expect("HMAC accepts keys of any length");
        m.update(b"shield.sealed-state.v1:");
        m.update(label.as_bytes());
        let key: [u8; 32] = m.finalize().into_bytes().into();
        Self(
            <Hmac<Sha256> as KeyInit>::new_from_slice(&key)
                .expect("HMAC accepts keys of any length"),
        )
    }

    /// A short name of the key (16 hex digits of a MAC under it), written
    /// in every sealed file: tells "sealed with another key" from
    /// "edited" when a file is refused.
    pub fn fingerprint(&self) -> String {
        hex::encode(&self.mac(b"shield.sealed-state.fingerprint")[..8])
    }

    fn mac(&self, signed: &[u8]) -> [u8; 32] {
        let mut m = self.0.clone();
        m.update(signed);
        m.finalize().into_bytes().into()
    }

    fn verify(&self, signed: &[u8], mac: &[u8; 32]) -> bool {
        let mut m = self.0.clone();
        m.update(signed);
        m.verify_slice(mac).is_ok()
    }
}

fn now_s() -> u64 {
    shield_core::datetime::UtcDateTime::now()
        .unix_timestamp()
        .max(0)
        .unsigned_abs()
}

/// The bytes of a sealed file holding `body`, saved now.
pub fn seal<T: Serialize>(body: &T, key: &SealKey) -> Result<Vec<u8>, String> {
    let body = serde_json::to_vec(body).map_err(|e| format!("cannot encode state: {e}"))?;
    let mut out = Vec::with_capacity(body.len() + 64 + TRAILER_LEN);
    out.extend_from_slice(
        format!(
            r#"{{"version":{VERSION},"saved":{},"key":"{}","body":"#,
            now_s(),
            key.fingerprint()
        )
        .as_bytes(),
    );
    out.extend_from_slice(&body);
    let mac = key.mac(&out);
    out.extend_from_slice(MAC_FIELD);
    out.extend_from_slice(hex::encode(mac).as_bytes());
    out.extend_from_slice(END);
    Ok(out)
}

/// The body of sealed bytes, after checking their MAC and save time.
/// `Err`: why they are refused.
pub fn open<T: DeserializeOwned>(data: &[u8], key: &SealKey) -> Result<T, String> {
    const FAILED: &str =
        "fails its authentication check (edited, truncated or written with another key)";
    let at = data
        .len()
        .checked_sub(TRAILER_LEN)
        .ok_or_else(|| FAILED.to_string())?;
    let (signed, trailer) = data.split_at(at);
    let digits = trailer
        .strip_prefix(MAC_FIELD)
        .and_then(|t| t.strip_suffix(END))
        .ok_or_else(|| FAILED.to_string())?;
    let mut mac = [0u8; 32];
    hex::decode_to_slice(digits, &mut mac).map_err(|_| FAILED.to_string())?;
    if !key.verify(signed, &mac) {
        // Not authenticated, so only a hint for the message: the
        // fingerprint the file claims.
        let mut doc = signed.to_vec();
        doc.push(b'}');
        let claimed = serde_json::from_slice::<Value>(&doc)
            .ok()
            .and_then(|v| v.get("key").and_then(Value::as_str).map(str::to_string));
        let ours = key.fingerprint();
        return Err(match claimed {
            Some(theirs) if theirs != ours => format!(
                "was sealed with another key (key {}, the configured key is {ours}): the key \
                 file changed or was replaced",
                theirs.chars().take(16).collect::<String>()
            ),
            _ => FAILED.into(),
        });
    }
    let mut doc = signed.to_vec();
    doc.push(b'}');
    let mut v: Value = serde_json::from_slice(&doc).map_err(|_| "is corrupt".to_string())?;
    match v.get("version").and_then(Value::as_u64) {
        Some(VERSION) => {}
        Some(n) => return Err(format!("has an unsupported version ({n})")),
        None => return Err("is corrupt".into()),
    }
    let saved = v
        .get("saved")
        .and_then(Value::as_u64)
        .ok_or_else(|| "is corrupt".to_string())?;
    let now = now_s();
    if saved > now.saturating_add(MAX_CLOCK_SKEW_S) {
        return Err(format!("was saved in the future (at {saved}, now {now})"));
    }
    let body = v
        .get_mut("body")
        .map(Value::take)
        .ok_or_else(|| "is corrupt".to_string())?;
    serde_json::from_value(body).map_err(|e| format!("is corrupt ({e})"))
}

/// Reads a state file: `Ok(None)` when it does not exist, `Err` (why) when
/// it is not a regular file, group or others can write it, it cannot be
/// read or it is larger than `max` bytes.
pub fn read(path: &Path, max: u64) -> Result<Option<Vec<u8>>, String> {
    let Some(file) = open_regular(path)? else {
        return Ok(None);
    };
    let mut data = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|e| format!("cannot be read ({e})"))?;
    if data.len() as u64 > max {
        return Err("is too large".into());
    }
    Ok(Some(data))
}

/// Opens a state file for reading: `Ok(None)` when it does not exist,
/// `Err` (why) when it is not a regular file or group or others can write
/// it. On Unix the file is opened without following a link or waiting, and
/// the file opened is the one checked.
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)] // `st_mode` is u16 on macOS, u32 on Linux.
fn open_regular(path: &Path) -> Result<Option<std::fs::File>, String> {
    use rustix::fs::{FileType, Mode, OFlags};
    use rustix::io::Errno;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = match rustix::fs::open(path, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        // A link (O_NOFOLLOW).
        Err(Errno::LOOP | Errno::MLINK) => return Err("is not a regular file".into()),
        Err(e) => return Err(format!("cannot be read ({e})")),
    };
    let st = rustix::fs::fstat(&fd).map_err(|e| format!("cannot be read ({e})"))?;
    if FileType::from_raw_mode(st.st_mode as _) != FileType::RegularFile {
        return Err("is not a regular file".into());
    }
    if (st.st_mode as u32) & 0o022 != 0 {
        return Err("is writable by group or others".into());
    }
    Ok(Some(std::fs::File::from(fd)))
}

#[cfg(not(unix))]
fn open_regular(path: &Path) -> Result<Option<std::fs::File>, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot be read ({e})")),
    };
    if !meta.file_type().is_file() {
        return Err("is not a regular file".into());
    }
    std::fs::File::open(path)
        .map(Some)
        .map_err(|e| format!("cannot be read ({e})"))
}

/// Loads a sealed file: `Ok(None)` when it does not exist; `Err` (why)
/// when it is refused (see the module docs). `key: None`: no key exists to
/// check it with, so an existing file is refused.
pub fn load<T: DeserializeOwned>(
    path: &Path,
    key: Option<&SealKey>,
    max: u64,
) -> Result<Option<T>, String> {
    let Some(data) = read(path, max)? else {
        return Ok(None);
    };
    let Some(key) = key else {
        return Err("cannot be verified: its key file is missing".into());
    };
    open(&data, key).map(Some)
}

/// Seals `body` and writes it atomically to `path` with mode 0600.
pub fn store<T: Serialize>(path: &Path, key: &SealKey, body: &T) -> std::io::Result<()> {
    let data = seal(body, key).map_err(std::io::Error::other)?;
    write_atomic(path, &data)
}

/// Writes `data` atomically to `path` (see the module docs).
pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", Uuid::now_v7().simple()));
    let tmp = PathBuf::from(tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    let result = f
        .write_all(data)
        .and_then(|()| f.sync_all())
        .and_then(|()| {
            drop(f);
            std::fs::rename(&tmp, path)
        });
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result?;
    sync_dir(path)
}

/// Syncs the directory of `path`, so that a rename in it survives a crash.
#[cfg(unix)]
fn sync_dir(path: &Path) -> std::io::Result<()> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    std::fs::File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Copies a refused file to `<path>.rejected.<unix time>` (`.<n>`
/// appended when taken) for inspection, leaving it in place; regular files
/// only, read as [`read`] does (no link followed, no wait). Returns where
/// the copy is kept.
pub fn copy_aside(path: &Path) -> std::io::Result<PathBuf> {
    let mut from = open_regular(path)
        .map_err(std::io::Error::other)?
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
    let mut base = path.as_os_str().to_owned();
    base.push(format!("{REJECTED_SUFFIX}.{}", now_s()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    for n in 0..1000 {
        let mut p = base.clone();
        if n > 0 {
            p.push(format!(".{n}"));
        }
        let kept = PathBuf::from(p);
        let mut to = match opts.open(&kept) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        return match std::io::copy(&mut from, &mut to).and_then(|_| to.sync_all()) {
            Ok(()) => Ok(kept),
            Err(e) => {
                drop(to);
                let _ = std::fs::remove_file(&kept);
                Err(e)
            }
        };
    }
    Err(std::io::Error::other("too many rejected state files"))
}

/// Renames a refused file to `<path>.rejected.<unix time>` (`.<n>`
/// appended when taken), so it stays for inspection and the next save does
/// not replace it. Returns where it is kept.
pub fn set_aside(path: &Path) -> std::io::Result<PathBuf> {
    let mut base = path.as_os_str().to_owned();
    base.push(format!("{REJECTED_SUFFIX}.{}", now_s()));
    let kept = (0..1000)
        .map(|n| {
            let mut p = base.clone();
            if n > 0 {
                p.push(format!(".{n}"));
            }
            PathBuf::from(p)
        })
        .find(|p| std::fs::symlink_metadata(p).is_err())
        .ok_or_else(|| std::io::Error::other("too many rejected state files"))?;
    std::fs::rename(path, &kept)?;
    Ok(kept)
}

/// Removes temp files of earlier writes (`<file>.<id>.tmp`, regular files
/// only, symlinks are not followed) left by a crash or a full disk.
/// Returns how many were removed.
pub fn sweep_stale_tmp(path: &Path) -> usize {
    let (Some(name), Some(dir)) = (path.file_name(), path.parent()) else {
        return 0;
    };
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let prefix = format!("{}.", name.to_string_lossy());
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for e in entries.flatten() {
        let file = e.file_name();
        let file = file.to_string_lossy();
        let Some(id) = file
            .strip_prefix(&prefix)
            .and_then(|r| r.strip_suffix(".tmp"))
        else {
            continue;
        };
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let is_file = std::fs::symlink_metadata(e.path()).is_ok_and(|m| m.file_type().is_file());
        if is_file && std::fs::remove_file(e.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Body {
        n: u32,
        name: String,
    }

    fn key(label: &str) -> SealKey {
        SealKey::derive(&[7u8; 32], label)
    }

    fn body() -> Body {
        Body {
            n: 3,
            name: "x".into(),
        }
    }

    #[test]
    fn round_trip() {
        let k = key("test");
        let data = seal(&body(), &k).unwrap();
        assert!(data.starts_with(br#"{"version":1,"saved":"#));
        assert_eq!(open::<Body>(&data, &k).unwrap(), body());
    }

    #[test]
    fn another_label_or_key_is_refused() {
        let data = seal(&body(), &key("a")).unwrap();
        assert!(open::<Body>(&data, &key("b")).is_err());
        let other = SealKey::derive(&[8u8; 32], "a");
        let err = open::<Body>(&data, &other).unwrap_err();
        assert!(err.contains("sealed with another key"), "{err}");
        assert!(err.contains(&key("a").fingerprint()), "{err}");
        assert!(err.contains(&other.fingerprint()), "{err}");
    }

    #[test]
    fn the_fingerprint_names_the_key_only() {
        let (a, b) = (key("a"), key("b"));
        assert_eq!(a.fingerprint(), key("a").fingerprint());
        assert_ne!(a.fingerprint(), b.fingerprint());
        assert_eq!(a.fingerprint().len(), 16);
        let data = seal(&body(), &a).unwrap();
        let text = String::from_utf8(data.clone()).unwrap();
        assert!(
            text.contains(&format!(r#""key":"{}""#, a.fingerprint())),
            "{text}"
        );
        // Edited, same key: not taken for a key change.
        let mut d = data.clone();
        let at = text.find(r#""n":3"#).unwrap() + 4;
        d[at] = b'4';
        let err = open::<Body>(&d, &a).unwrap_err();
        assert!(err.contains("fails its authentication check"), "{err}");
        // A file without a fingerprint (written before it was added).
        let mut old = br#"{"version":1,"saved":1,"body":{"n":1,"name":"y"}"#.to_vec();
        let mac = a.mac(&old);
        old.extend_from_slice(MAC_FIELD);
        old.extend_from_slice(hex::encode(mac).as_bytes());
        old.extend_from_slice(END);
        assert_eq!(open::<Body>(&old, &a).unwrap().n, 1);
        let err = open::<Body>(&old, &b).unwrap_err();
        assert!(err.contains("fails its authentication check"), "{err}");
    }

    #[test]
    fn any_edit_is_refused() {
        let k = key("test");
        let data = seal(&body(), &k).unwrap();
        for i in 0..data.len() {
            let mut d = data.clone();
            d[i] ^= 0x01;
            assert!(open::<Body>(&d, &k).is_err(), "byte {i} flipped");
        }
        assert!(open::<Body>(&data[..data.len() - 1], &k).is_err());
        assert!(open::<Body>(b"", &k).is_err());
        assert!(open::<Body>(b"{}", &k).is_err());
    }

    #[test]
    fn future_save_is_refused() {
        let k = key("test");
        let saved = now_s() + MAX_CLOCK_SKEW_S + 60;
        let mut out =
            format!(r#"{{"version":1,"saved":{saved},"body":{{"n":1,"name":"y"}}"#).into_bytes();
        let mac = k.mac(&out);
        out.extend_from_slice(MAC_FIELD);
        out.extend_from_slice(hex::encode(mac).as_bytes());
        out.extend_from_slice(END);
        let err = open::<Body>(&out, &k).unwrap_err();
        assert!(err.contains("future"), "{err}");
    }

    #[test]
    fn store_load_and_set_aside() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let k = key("test");
        assert_eq!(load::<Body>(&path, Some(&k), 1024).unwrap(), None);
        store(&path, &k, &body()).unwrap();
        assert_eq!(load::<Body>(&path, Some(&k), 1024).unwrap(), Some(body()));
        assert!(load::<Body>(&path, None, 1024).is_err());
        assert!(load::<Body>(&path, Some(&k), 8)
            .unwrap_err()
            .contains("too large"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
            assert!(load::<Body>(&path, Some(&k), 1024)
                .unwrap_err()
                .contains("writable"));
        }
        let kept = set_aside(&path).unwrap();
        assert!(!path.exists());
        assert!(kept
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("state.json.rejected."));
    }

    /// A link or a FIFO in the file's place is refused at once, without
    /// following or waiting; a copy for inspection is taken of a regular
    /// file only.
    #[cfg(unix)]
    #[test]
    fn only_a_regular_file_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let k = key("test");
        store(&path, &k, &body()).unwrap();
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(read(&link, 1024).unwrap_err(), "is not a regular file");
        assert!(copy_aside(&link).is_err());

        let fifo = dir.path().join("fifo.json");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        let (tx, rx) = std::sync::mpsc::channel();
        let f = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send((read(&f, 1024), copy_aside(&f).is_err()));
        });
        let (r, refused) = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("a FIFO does not block");
        assert_eq!(r.unwrap_err(), "is not a regular file");
        assert!(refused);

        let kept = copy_aside(&path).unwrap();
        assert_eq!(std::fs::read(&kept).unwrap(), std::fs::read(&path).unwrap());
        assert!(path.exists(), "left in place");
        assert_eq!(load::<Body>(&path, Some(&k), 1024).unwrap(), Some(body()));
    }

    #[test]
    fn sweeps_only_own_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let tmp = dir
            .path()
            .join(format!("state.json.{}.tmp", Uuid::now_v7().simple()));
        std::fs::write(&tmp, b"x").unwrap();
        let other = dir.path().join("other.json.0123.tmp");
        std::fs::write(&other, b"x").unwrap();
        assert_eq!(sweep_stale_tmp(&path), 1);
        assert!(!tmp.exists());
        assert!(other.exists());
    }
}
