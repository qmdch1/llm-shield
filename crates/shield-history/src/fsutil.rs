//! Small filesystem helpers: atomic private files, directory creation and
//! free-space checks (no `unsafe`; `statvfs` comes from rustix).

use std::io::Write;
use std::path::{Path, PathBuf};

/// Creates `dir` (and parents) with mode 0700 when it does not exist.
pub(crate) fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    if dir.as_os_str().is_empty() || dir.is_dir() {
        return Ok(());
    }
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)
}

/// fsync of a directory, so a rename inside it is durable (unix; a no-op
/// elsewhere).
pub(crate) fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    {
        let dir = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        if let Ok(f) = std::fs::File::open(dir) {
            let _ = f.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
}

fn tmp_path(path: &Path) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or_default();
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".tmp.{}.{nanos}", std::process::id()));
    PathBuf::from(name)
}

/// Writes `bytes` to `path` atomically: a temp file (mode 0600) in the same
/// directory is written and fsynced, then moved into place and the
/// directory fsynced. With `overwrite = false` an existing `path` is never
/// replaced (`AlreadyExists` is returned instead). Missing parent
/// directories are created with mode 0700.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8], overwrite: bool) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new(""));
    ensure_private_dir(dir)?;
    let tmp = tmp_path(path);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let result = (|| {
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        if overwrite {
            return std::fs::rename(&tmp, path);
        }
        // hard_link fails if `path` exists: no window in which a file
        // created by someone else could be replaced.
        match std::fs::hard_link(&tmp, path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e),
            // Filesystems without hard links: best-effort check + rename.
            Err(_) if path.exists() => Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "file exists",
            )),
            Err(_) => std::fs::rename(&tmp, path),
        }
    })();
    let _ = std::fs::remove_file(&tmp);
    if result.is_ok() {
        sync_dir(dir);
    }
    result
}

/// Free and total bytes of the filesystem holding `path` (unix).
pub(crate) fn disk_space(path: &Path) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        let probe = if path.exists() {
            path.to_path_buf()
        } else {
            path.parent()?.to_path_buf()
        };
        let probe = if probe.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            probe
        };
        let st = rustix::fs::statvfs(&probe).ok()?;
        let unit = if st.f_frsize > 0 {
            st.f_frsize
        } else {
            st.f_bsize
        };
        Some((
            st.f_bavail.saturating_mul(unit),
            st.f_blocks.saturating_mul(unit),
        ))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_never_overwrites_unless_asked() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x/y/f");
        write_atomic(&p, b"one", false).unwrap();
        let e = write_atomic(&p, b"two", false).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&p).unwrap(), b"one");
        write_atomic(&p, b"three", true).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"three");
        // No temp files left behind.
        let n = std::fs::read_dir(p.parent().unwrap()).unwrap().count();
        assert_eq!(n, 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(m, 0o600);
        }
    }

    #[cfg(unix)]
    #[test]
    fn disk_space_reports_something() {
        let dir = tempfile::tempdir().unwrap();
        let (free, total) = disk_space(&dir.path().join("missing.db")).unwrap();
        assert!(total > 0 && free <= total);
    }
}
