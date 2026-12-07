//! Small persisted state files of the proxy (risk scores, quota counters,
//! integrity baselines): atomic writes, stale temp file cleanup and the
//! back-off after repeated write failures, shared so every file behaves the
//! same on a full or read-only disk.
//!
//! * [`write_atomic`]: new 0600 temp file `<file>.<uuid>.tmp` in the same
//!   directory, write, fsync, rename over the target (a symlink at the
//!   target is replaced, never followed). The temp file is removed after
//!   any error once it exists, so a full disk does not leave one partial
//!   file per attempt.
//! * [`sweep_stale_tmp`]: removes such temp files left by a crash (regular
//!   files only; symlinks and directories are left alone). Call at startup
//!   when a state path is set.
//! * [`SaveBackoff`]: after [`BACKOFF_AFTER`] consecutive failures periodic
//!   writes are skipped for a growing interval (1, 2, 4 ... minutes, up to
//!   [`MAX_SAVE_BACKOFF`]); shutdown writes always try. It tells the caller
//!   what to log so a failure streak does not log every minute.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use uuid::Uuid;

/// Periodic writes are skipped for up to this long after repeated failures.
pub(crate) const MAX_SAVE_BACKOFF: Duration = Duration::from_secs(30 * 60);
/// Consecutive write failures before periodic writes back off.
pub(crate) const BACKOFF_AFTER: u32 = 3;

/// Writes `data` atomically to `path` (see the module docs).
pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    write_atomic_with(path, data, |f, d| f.write_all(d))
}

/// [`write_atomic`] with the write step injectable (tests simulate a full
/// disk).
pub(crate) fn write_atomic_with(
    path: &Path,
    data: &[u8],
    write: impl FnOnce(&mut std::fs::File, &[u8]) -> std::io::Result<()>,
) -> std::io::Result<()> {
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
    let result = write(&mut f, data)
        .and_then(|()| f.sync_all())
        .and_then(|()| {
            drop(f);
            std::fs::rename(&tmp, path)
        });
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Removes temp files of earlier writes (`<state file>.<id>.tmp`, regular
/// files only, symlinks are not followed) left by a crash or a full disk.
/// Returns how many were removed (the caller logs).
pub(crate) fn sweep_stale_tmp(path: &Path) -> usize {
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
        let f = e.file_name();
        let f = f.to_string_lossy();
        if !(f.starts_with(&prefix) && f.ends_with(".tmp") && f.len() > prefix.len() + 4) {
            continue;
        }
        let p = e.path();
        if std::fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_file())
            && std::fs::remove_file(&p).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

/// What a failed write should log (see [`SaveBackoff::failed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailureLog {
    /// First failure of a streak: a warning.
    First,
    /// The streak reached [`BACKOFF_AFTER`]: periodic writes now back off
    /// (a warning that says so).
    BackingOff,
    /// Any other failure of the streak: debug only.
    Repeat,
}

/// Failure streak and back-off of one state file's writes.
#[derive(Debug, Default)]
pub(crate) struct SaveBackoff {
    /// The last write failed.
    failing: AtomicBool,
    /// Consecutive failed writes.
    failures: AtomicU32,
    /// Periodic writes are skipped until then.
    retry_at: Mutex<Option<Instant>>,
}

impl SaveBackoff {
    /// A periodic write at `now` should be skipped (backing off).
    pub(crate) fn skip(&self, now: Instant) -> bool {
        self.retry_at
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|t| now < t)
    }

    /// A write succeeded (or there was nothing to write): resets the
    /// streak. True when this ends a failure streak (log the recovery).
    pub(crate) fn succeeded(&self) -> bool {
        self.failures.store(0, Ordering::Relaxed);
        *self.retry_at.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.failing.swap(false, Ordering::Relaxed)
    }

    /// A write failed at `now`: counts it, schedules the back-off and says
    /// what to log. Returns `(consecutive failures, log)`.
    pub(crate) fn failed(&self, now: Instant) -> (u32, FailureLog) {
        let n = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
        if n >= BACKOFF_AFTER {
            let secs = 60u64.saturating_mul(1 << (n - BACKOFF_AFTER).min(5));
            let backoff = Duration::from_secs(secs).min(MAX_SAVE_BACKOFF);
            *self.retry_at.lock().unwrap_or_else(|e| e.into_inner()) = now.checked_add(backoff);
            if n == BACKOFF_AFTER {
                return (n, FailureLog::BackingOff);
            }
        }
        if self.failing.swap(true, Ordering::Relaxed) {
            (n, FailureLog::Repeat)
        } else {
            (n, FailureLog::First)
        }
    }

    /// Consecutive failed writes.
    #[cfg(test)]
    pub(crate) fn failures(&self) -> u32 {
        self.failures.load(Ordering::Relaxed)
    }

    /// End of the current back-off, if any.
    #[cfg(test)]
    pub(crate) fn retry_at(&self) -> Option<Instant> {
        *self.retry_at.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_caps_and_resets() {
        let b = SaveBackoff::default();
        let now = Instant::now();
        assert!(!b.skip(now));
        assert_eq!(b.failed(now), (1, FailureLog::First));
        assert_eq!(b.failed(now), (2, FailureLog::Repeat));
        assert!(!b.skip(now), "no back-off before {BACKOFF_AFTER} failures");
        assert_eq!(b.failed(now), (3, FailureLog::BackingOff));
        assert_eq!(b.retry_at(), Some(now + Duration::from_secs(60)));
        assert!(b.skip(now + Duration::from_secs(59)));
        assert!(!b.skip(now + Duration::from_secs(60)));
        assert_eq!(b.failed(now), (4, FailureLog::Repeat));
        assert_eq!(b.retry_at(), Some(now + Duration::from_secs(120)));
        for _ in 0..10 {
            b.failed(now);
        }
        assert_eq!(b.retry_at(), Some(now + MAX_SAVE_BACKOFF));
        assert!(b.succeeded(), "ends the streak");
        assert!(!b.succeeded());
        assert_eq!(b.failures(), 0);
        assert!(!b.skip(now));
        assert_eq!(
            b.failed(now),
            (1, FailureLog::First),
            "a new streak warns again"
        );
    }
}
