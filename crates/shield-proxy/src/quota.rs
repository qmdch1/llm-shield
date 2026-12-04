//! Per-key (and optional per-user) token quotas: a daily budget (resets at
//! 00:00 UTC) and a calendar-month budget (UTC) (D68/D69/D109).
//!
//! Before forwarding, a request reserves `input estimate + max_tokens x n`
//! against every bucket and period at once ([`QuotaTracker::reserve_limits`]
//! is one critical section: all or nothing). The reservation is settled with
//! the upstream `usage.total_tokens` when the response carries it; otherwise
//! the full reservation is charged, to the daily and the monthly counter.
//!
//! With a state path (`inbound.quota.persist`, file [`STATE_FILE`] next to
//! the history database) the counters survive restarts:
//! [`QuotaTracker::persist`] writes them (atomically: temp file in the same
//! directory, then rename; mode 0600; a symlink at the target is replaced,
//! never followed) when something was charged, and the file is loaded on
//! start. Periods that ended while the proxy was down are dropped on load;
//! a missing, oversized ([`MAX_STATE_READ`]), corrupt or foreign file is
//! logged and ignored. In-flight reservations are not persisted.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, TryLockError};

use chrono::{Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use shield_config::QuotaConfig;
use uuid::Uuid;

use crate::auth::KeyEntry;

/// Name of the persisted state file (next to the history database).
pub(crate) const STATE_FILE: &str = "quota-state.json";
/// Largest state file read (a larger one is ignored).
pub(crate) const MAX_STATE_READ: u64 = 16 * 1024 * 1024;
const STATE_VERSION: u32 = 1;

#[derive(Default)]
struct Usage {
    day: Option<NaiveDate>,
    used: u64,
    /// First day of the month `month_used` belongs to.
    month: Option<NaiveDate>,
    month_used: u64,
    reserved: u64,
}

pub struct QuotaTracker {
    map: Mutex<HashMap<String, Usage>>,
    state_path: Option<PathBuf>,
    /// Counters changed since the last write.
    dirty: AtomicBool,
    save_failing: AtomicBool,
    save_lock: Mutex<()>,
}

/// One quota bucket and its budgets (`None` = unlimited for that period).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaBucket {
    pub key: String,
    pub daily: Option<u64>,
    pub monthly: Option<u64>,
}

/// The period whose budget a request did not fit in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaPeriod {
    Daily,
    Monthly,
}

/// The buckets a request is charged to: the key (per-key `daily_tokens` /
/// `monthly_tokens` override the global per-key budgets) and, with a user,
/// `<key>|<user>` (per-user budgets). Buckets without any budget are left out.
/// Feed the result to [`QuotaTracker::reserve_limits`].
#[allow(dead_code)] // the handler still builds daily-only buckets
pub fn buckets_for(
    cfg: &QuotaConfig,
    key: Option<&KeyEntry>,
    key_id: Option<&str>,
    user: Option<&str>,
) -> Vec<QuotaBucket> {
    let mut out = Vec::new();
    if let Some(k) = key {
        let daily = k.daily_tokens.or(cfg.per_key_daily_tokens);
        let monthly = k.monthly_tokens.or(cfg.per_key_monthly_tokens);
        if daily.is_some() || monthly.is_some() {
            out.push(QuotaBucket {
                key: k.id.clone(),
                daily,
                monthly,
            });
        }
    }
    if let Some(user) = user {
        let (daily, monthly) = (cfg.per_user_daily_tokens, cfg.per_user_monthly_tokens);
        if daily.is_some() || monthly.is_some() {
            out.push(QuotaBucket {
                key: format!("{}|{user}", key_id.unwrap_or("-")),
                daily,
                monthly,
            });
        }
    }
    out
}

/// An outstanding reservation. Dropping it charges the full reserved
/// amount; call [`Reservation::settle`] or [`Reservation::release`] to
/// charge something else.
pub struct Reservation {
    tracker: Arc<QuotaTracker>,
    /// Every quota bucket charged (key, and key + user).
    keys: Vec<String>,
    amount: u64,
    done: bool,
}

fn today() -> NaiveDate {
    Utc::now().date_naive()
}

fn month_of(day: NaiveDate) -> NaiveDate {
    day.with_day(1).unwrap_or(day)
}

#[derive(Serialize, Deserialize)]
struct StateFile {
    version: u32,
    entries: Vec<StateEntry>,
}

#[derive(Serialize, Deserialize)]
struct StateEntry {
    key: String,
    day: NaiveDate,
    used: u64,
    month: NaiveDate,
    month_used: u64,
}

impl QuotaTracker {
    #[cfg(test)]
    pub fn new() -> Arc<Self> {
        Self::with_state_path(None)
    }

    /// A tracker that persists to `state_path` (when given) and starts from
    /// the counters stored there.
    pub fn with_state_path(state_path: Option<PathBuf>) -> Arc<Self> {
        let mut map = HashMap::new();
        if let Some(file) = state_path.as_deref().and_then(read_state) {
            let day = today();
            let month = month_of(day);
            for e in file.entries {
                let used = if e.day == day { e.used } else { 0 };
                let month_used = if e.month == month { e.month_used } else { 0 };
                if used == 0 && month_used == 0 {
                    continue;
                }
                map.insert(
                    e.key,
                    Usage {
                        day: Some(day),
                        used,
                        month: Some(month),
                        month_used,
                        reserved: 0,
                    },
                );
            }
        }
        Arc::new(Self {
            map: Mutex::new(map),
            state_path,
            dirty: AtomicBool::new(false),
            save_failing: AtomicBool::new(false),
            save_lock: Mutex::new(()),
        })
    }

    #[cfg(test)]
    fn with<R>(&self, key: &str, f: impl FnOnce(&mut Usage) -> R) -> R {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        f(Self::entry(&mut map, key, today()))
    }

    /// Reserves `amount` tokens for `key` if it fits in the daily `limit`.
    #[cfg(test)]
    pub fn reserve(self: &Arc<Self>, key: &str, amount: u64, limit: u64) -> Option<Reservation> {
        self.reserve_all(&[(key.to_string(), limit)], amount)
    }

    /// Reserves `amount` tokens in every `(bucket, daily limit)` if it fits
    /// in all of them (all or nothing, under one lock).
    pub fn reserve_all(
        self: &Arc<Self>,
        buckets: &[(String, u64)],
        amount: u64,
    ) -> Option<Reservation> {
        let buckets: Vec<_> = buckets
            .iter()
            .map(|(key, limit)| QuotaBucket {
                key: key.clone(),
                daily: Some(*limit),
                monthly: None,
            })
            .collect();
        self.reserve_limits(&buckets, amount).ok()
    }

    /// Reserves `amount` tokens in every bucket if it fits in all of their
    /// daily and monthly budgets (all or nothing, under one lock). On
    /// failure returns the period that was exhausted (daily first).
    pub fn reserve_limits(
        self: &Arc<Self>,
        buckets: &[QuotaBucket],
        amount: u64,
    ) -> Result<Reservation, QuotaPeriod> {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let day = today();
        let mut exhausted = None;
        for b in buckets {
            let u = Self::entry(&mut map, &b.key, day);
            let inflight = u.reserved.saturating_add(amount);
            if b.daily.is_some_and(|l| u.used.saturating_add(inflight) > l) {
                exhausted = Some(QuotaPeriod::Daily);
                break;
            }
            if b.monthly
                .is_some_and(|l| u.month_used.saturating_add(inflight) > l)
            {
                exhausted = Some(QuotaPeriod::Monthly);
            }
        }
        if let Some(p) = exhausted {
            return Err(p);
        }
        for b in buckets {
            Self::entry(&mut map, &b.key, day).reserved += amount;
        }
        Ok(Reservation {
            tracker: self.clone(),
            keys: buckets.iter().map(|b| b.key.clone()).collect(),
            amount,
            done: false,
        })
    }

    /// The entry of `key` with expired day / month counters reset.
    fn entry<'a>(map: &'a mut HashMap<String, Usage>, key: &str, day: NaiveDate) -> &'a mut Usage {
        let u = map.entry(key.to_string()).or_default();
        if u.day != Some(day) {
            u.day = Some(day);
            u.used = 0;
            // Reservations made before midnight are settled against the new day.
        }
        let month = month_of(day);
        if u.month != Some(month) {
            u.month = Some(month);
            u.month_used = 0;
        }
        u
    }

    /// Tokens charged today (settled only).
    #[cfg(test)]
    pub fn used(&self, key: &str) -> u64 {
        self.with(key, |u| u.used)
    }

    /// Tokens charged this month (settled only).
    #[cfg(test)]
    pub fn used_month(&self, key: &str) -> u64 {
        self.with(key, |u| u.month_used)
    }

    /// Drops entries without a current charge or reservation.
    pub fn housekeeping(&self) {
        let day = today();
        let month = month_of(day);
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, u| {
            u.reserved > 0
                || (u.day == Some(day) && u.used > 0)
                || (u.month == Some(month) && u.month_used > 0)
        });
    }

    fn finish(&self, keys: &[String], reserved: u64, charge: u64) {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let day = today();
        for key in keys {
            let u = Self::entry(&mut map, key, day);
            u.reserved = u.reserved.saturating_sub(reserved);
            u.used = u.used.saturating_add(charge);
            u.month_used = u.month_used.saturating_add(charge);
        }
        if charge > 0 {
            self.dirty.store(true, Ordering::Release);
        }
    }

    // ------------------------------------------------------------ persistence

    /// Persistence is on and counters changed since the last write.
    pub(crate) fn needs_save(&self) -> bool {
        self.state_path.is_some() && self.dirty.load(Ordering::Acquire)
    }

    /// Writes the state file if counters changed (logs failures). With
    /// `wait` false, returns at once when another write is in progress.
    pub(crate) fn persist(&self, wait: bool) {
        match self.save(wait) {
            Ok(()) => self.save_failing.store(false, Ordering::Relaxed),
            Err(e) => {
                let path = self.state_path.as_deref().unwrap_or(Path::new(STATE_FILE));
                if self.save_failing.swap(true, Ordering::Relaxed) {
                    tracing::debug!(target: "shield::quota", path = %path.display(), error = %e, "cannot write quota state");
                } else {
                    tracing::warn!(target: "shield::quota", path = %path.display(), error = %e, "cannot write quota state (will retry)");
                }
            }
        }
    }

    fn save(&self, wait: bool) -> std::io::Result<()> {
        let Some(path) = &self.state_path else {
            return Ok(());
        };
        let _guard = if wait {
            self.save_lock.lock().unwrap_or_else(|e| e.into_inner())
        } else {
            match self.save_lock.try_lock() {
                Ok(g) => g,
                Err(TryLockError::Poisoned(e)) => e.into_inner(),
                Err(TryLockError::WouldBlock) => return Ok(()),
            }
        };
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return Ok(());
        }
        let result = self.write_state(path);
        if result.is_err() {
            self.dirty.store(true, Ordering::Release);
        }
        result
    }

    fn write_state(&self, path: &Path) -> std::io::Result<()> {
        let day = today();
        let month = month_of(day);
        let entries: Vec<StateEntry> = {
            let map = self.map.lock().unwrap_or_else(|e| e.into_inner());
            map.iter()
                .filter_map(|(key, u)| {
                    let used = if u.day == Some(day) { u.used } else { 0 };
                    let month_used = if u.month == Some(month) {
                        u.month_used
                    } else {
                        0
                    };
                    (used > 0 || month_used > 0).then(|| StateEntry {
                        key: key.clone(),
                        day,
                        used,
                        month,
                        month_used,
                    })
                })
                .collect()
        };
        let data = serde_json::to_vec(&StateFile {
            version: STATE_VERSION,
            entries,
        })
        .map_err(std::io::Error::other)?;
        write_atomic(path, &data)
    }
}

/// Reads and parses the state file; `None` (with a warning unless the file
/// does not exist) when it is missing, not a regular file, too big,
/// unreadable, corrupt or of another version.
fn read_state(path: &Path) -> Option<StateFile> {
    let warn = |what: &str| {
        tracing::warn!(target: "shield::quota", path = %path.display(), "{what}; starting with empty quota state");
        None
    };
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => return warn(&format!("cannot read quota state file ({e})")),
    };
    if !meta.file_type().is_file() {
        return warn("quota state file is not a regular file");
    }
    if meta.len() > MAX_STATE_READ {
        return warn("quota state file is too large");
    }
    let mut data = Vec::new();
    let read =
        std::fs::File::open(path).and_then(|f| f.take(MAX_STATE_READ + 1).read_to_end(&mut data));
    if let Err(e) = read {
        return warn(&format!("cannot read quota state file ({e})"));
    }
    if data.len() as u64 > MAX_STATE_READ {
        return warn("quota state file is too large");
    }
    match serde_json::from_slice::<StateFile>(&data) {
        Ok(s) if s.version == STATE_VERSION => Some(s),
        Ok(_) => warn("quota state file has an unsupported version"),
        Err(e) => warn(&format!("quota state file is corrupt ({e})")),
    }
}

/// Writes `data` to a new 0600 temp file in `path`'s directory and renames
/// it over `path` (a symlink at `path` is replaced, not followed).
fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", Uuid::now_v7().simple()));
    let tmp = PathBuf::from(tmp);
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

impl Reservation {
    /// Charges the actual usage reported by the upstream.
    pub fn settle(mut self, actual: u64) {
        self.done = true;
        self.tracker.finish(&self.keys, self.amount, actual);
    }

    /// Charges nothing (the upstream did not process the request).
    pub fn release(mut self) {
        self.done = true;
        self.tracker.finish(&self.keys, self.amount, 0);
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.done {
            self.tracker.finish(&self.keys, self.amount, self.amount);
        }
    }
}

/// Settles a streaming request's reservation from the upstream SSE chunks
/// (ING-5). Shield always asks the upstream for a usage chunk
/// (`stream_options.include_usage`), whatever the client asked, so the
/// charge is the upstream `usage.total_tokens`. When the stream ends
/// without one (upstream ignored the option, stream cut short, client
/// disconnected) the full reservation is charged, or more if the output
/// seen so far (every string in `delta` / `text`, ~2 chars per token)
/// already exceeds it.
pub struct StreamMeter {
    reservation: Option<Reservation>,
    input_tokens: u64,
    out_chars: u64,
    usage: Option<u64>,
}

/// Characters of every string value under `v` (keys excluded).
fn string_chars(v: &serde_json::Value) -> u64 {
    match v {
        serde_json::Value::String(s) => s.chars().count() as u64,
        serde_json::Value::Array(a) => a.iter().map(string_chars).sum(),
        serde_json::Value::Object(o) => o.values().map(string_chars).sum(),
        _ => 0,
    }
}

impl StreamMeter {
    pub fn new(reservation: Option<Reservation>, input_tokens: u64) -> Self {
        Self {
            reservation,
            input_tokens,
            out_chars: 0,
            usage: None,
        }
    }

    /// Accounts one parsed upstream chunk (before any sanitizing).
    pub fn observe_chunk(&mut self, chunk: &serde_json::Map<String, serde_json::Value>) {
        if self.reservation.is_none() {
            return;
        }
        if let Some(t) = chunk
            .get("usage")
            .and_then(|u| u.get("total_tokens"))
            .and_then(serde_json::Value::as_u64)
        {
            self.usage = Some(t);
        }
        if let Some(choices) = chunk.get("choices").and_then(|c| c.as_array()) {
            for c in choices {
                for k in ["delta", "text", "message"] {
                    if let Some(v) = c.get(k) {
                        self.out_chars = self.out_chars.saturating_add(string_chars(v));
                    }
                }
            }
        }
    }
}

impl Drop for StreamMeter {
    fn drop(&mut self) {
        if let Some(r) = self.reservation.take() {
            let actual = self.usage.unwrap_or_else(|| {
                r.amount
                    .max(self.input_tokens.saturating_add(self.out_chars.div_ceil(2)))
            });
            r.settle(actual);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserve_settle_release() {
        let q = QuotaTracker::new();
        let r = q.reserve("k", 60, 100).unwrap();
        assert!(q.reserve("k", 50, 100).is_none(), "reserved counts");
        r.settle(10);
        assert_eq!(q.used("k"), 10);
        let r = q.reserve("k", 90, 100).unwrap();
        r.release();
        assert_eq!(q.used("k"), 10);
        drop(q.reserve("k", 30, 100).unwrap());
        assert_eq!(q.used("k"), 40, "dropped reservation charged in full");
        assert!(q.reserve("other", 100, 100).is_some());
    }

    #[test]
    fn per_user_buckets_share_the_key_quota() {
        let q = QuotaTracker::new();
        let both = |user: &str| vec![("k".to_string(), 100), (format!("k|{user}"), 60)];
        let a = q.reserve_all(&both("alice"), 50).unwrap();
        assert!(
            q.reserve_all(&both("alice"), 20).is_none(),
            "alice's own cap"
        );
        let b = q.reserve_all(&both("bob"), 40).unwrap();
        assert!(q.reserve_all(&both("carol"), 20).is_none(), "key ceiling");
        assert_eq!(q.used("k|carol"), 0, "nothing reserved on failure");
        a.settle(10);
        b.release();
        assert_eq!(q.used("k"), 10);
        assert_eq!(q.used("k|alice"), 10);
        assert_eq!(q.used("k|bob"), 0);
        assert!(q.reserve_all(&both("carol"), 60).is_some());
    }

    fn bucket(key: &str, daily: Option<u64>, monthly: Option<u64>) -> QuotaBucket {
        QuotaBucket {
            key: key.into(),
            daily,
            monthly,
        }
    }

    #[test]
    fn monthly_budget_exhausted_while_daily_is_not() {
        let q = QuotaTracker::new();
        let b = [bucket("k", Some(1000), Some(100))];
        q.reserve_limits(&b, 60).unwrap().settle(60);
        assert_eq!(q.used_month("k"), 60);
        assert_eq!(q.reserve_limits(&b, 50).err(), Some(QuotaPeriod::Monthly));
        let r = q.reserve_limits(&b, 40).unwrap();
        assert_eq!(
            q.reserve_limits(&b, 1).err(),
            Some(QuotaPeriod::Monthly),
            "reserved counts"
        );
        r.release();
        assert_eq!(q.used_month("k"), 60);
        // The daily budget is reported first and nothing is reserved on failure.
        let both = [
            bucket("k", Some(60), Some(100)),
            bucket("u", None, Some(10)),
        ];
        assert_eq!(q.reserve_limits(&both, 5).err(), Some(QuotaPeriod::Daily));
        let both = [
            bucket("k", Some(1000), Some(100)),
            bucket("u", None, Some(10)),
        ];
        assert_eq!(
            q.reserve_limits(&both, 20).err(),
            Some(QuotaPeriod::Monthly)
        );
        assert!(q
            .reserve_limits(&[bucket("k", Some(1000), Some(100))], 40)
            .is_ok());
    }

    #[test]
    fn dropped_reservation_charges_both_periods() {
        let q = QuotaTracker::new();
        drop(
            q.reserve_limits(&[bucket("k", Some(100), Some(100))], 30)
                .unwrap(),
        );
        assert_eq!((q.used("k"), q.used_month("k")), (30, 30));
    }

    #[test]
    fn buckets_use_key_overrides_and_skip_unlimited() {
        let cfg = QuotaConfig {
            per_key_daily_tokens: Some(10),
            per_key_monthly_tokens: Some(100),
            per_user_monthly_tokens: Some(50),
            ..QuotaConfig::default()
        };
        let auth: shield_config::AuthConfig = serde_json::from_value(serde_json::json!({
            "keys":[{"id":"a","sha256":"00".repeat(32)},
                    {"id":"b","sha256":"11".repeat(32),"monthly_tokens":7,"daily_tokens":3}]
        }))
        .unwrap();
        let auth = crate::auth::Authenticator::from_config(&auth);
        let got = buckets_for(&cfg, Some(auth.key(0)), Some("a"), Some("u"));
        assert_eq!(
            got,
            [
                bucket("a", Some(10), Some(100)),
                bucket("a|u", None, Some(50))
            ]
        );
        let got = buckets_for(&cfg, Some(auth.key(1)), Some("b"), None);
        assert_eq!(got, [bucket("b", Some(3), Some(7))]);
        assert!(buckets_for(
            &QuotaConfig::default(),
            Some(auth.key(0)),
            Some("a"),
            Some("u")
        )
        .is_empty());
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("shield-quota-{}", Uuid::now_v7().simple()));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn state(&self) -> PathBuf {
            self.0.join(STATE_FILE)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn counters_survive_a_restart() {
        let dir = TempDir::new();
        let b = [bucket("k", Some(100), Some(1000))];
        let q = QuotaTracker::with_state_path(Some(dir.state()));
        assert!(!q.needs_save());
        q.reserve_limits(&b, 70).unwrap().settle(70);
        assert!(q.needs_save());
        q.persist(true);
        assert!(!q.needs_save());
        drop(q);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.state()).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let names: Vec<_> = std::fs::read_dir(&dir.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, [STATE_FILE], "no temp file left behind");
        let q = QuotaTracker::with_state_path(Some(dir.state()));
        assert_eq!((q.used("k"), q.used_month("k")), (70, 70));
        assert!(q.reserve_limits(&b, 40).is_err());
        assert!(q.reserve_limits(&b, 30).is_ok());
    }

    #[test]
    fn expired_periods_are_dropped_on_load() {
        let dir = TempDir::new();
        let (day, month) = (today(), month_of(today()));
        let old_day = day - chrono::Days::new(40);
        let old_month = month_of(old_day);
        let e = |key: &str, day, used, month, month_used| StateEntry {
            key: key.into(),
            day,
            used,
            month,
            month_used,
        };
        let file = StateFile {
            version: STATE_VERSION,
            entries: vec![
                e("both-old", old_day, 5, old_month, 9),
                e("day-old", old_day, 5, month, 9),
                e("month-old", day, 5, old_month, 9),
                e("current", day, 1, month, 2),
            ],
        };
        std::fs::write(dir.state(), serde_json::to_vec(&file).unwrap()).unwrap();
        let q = QuotaTracker::with_state_path(Some(dir.state()));
        assert_eq!((q.used("both-old"), q.used_month("both-old")), (0, 0));
        assert_eq!((q.used("day-old"), q.used_month("day-old")), (0, 9));
        assert_eq!((q.used("month-old"), q.used_month("month-old")), (5, 0));
        assert_eq!((q.used("current"), q.used_month("current")), (1, 2));
    }

    #[test]
    fn corrupt_oversized_or_foreign_state_is_ignored() {
        for content in [
            b"{ not json".to_vec(),
            br#"{"version":99,"entries":[]}"#.to_vec(),
            br#"{"version":1,"entries":[{"key":"k"}]}"#.to_vec(),
            Vec::new(),
        ] {
            let dir = TempDir::new();
            std::fs::write(dir.state(), content).unwrap();
            let q = QuotaTracker::with_state_path(Some(dir.state()));
            assert_eq!(q.used("k"), 0);
            // Saving replaces the bad file.
            q.reserve_limits(&[bucket("k", Some(10), None)], 4)
                .unwrap()
                .settle(4);
            q.persist(true);
            let q = QuotaTracker::with_state_path(Some(dir.state()));
            assert_eq!(q.used("k"), 4);
        }
        let dir = TempDir::new();
        let f = std::fs::File::create(dir.state()).unwrap();
        f.set_len(MAX_STATE_READ + 1).unwrap(); // sparse
        assert!(read_state(&dir.state()).is_none());
        // A directory is not a state file.
        let dir = TempDir::new();
        std::fs::create_dir(dir.state()).unwrap();
        assert!(read_state(&dir.state()).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_state_is_neither_read_nor_followed() {
        let dir = TempDir::new();
        let target = dir.0.join("target.json");
        let file = StateFile {
            version: STATE_VERSION,
            entries: vec![StateEntry {
                key: "k".into(),
                day: today(),
                used: 9,
                month: month_of(today()),
                month_used: 9,
            }],
        };
        std::fs::write(&target, serde_json::to_vec(&file).unwrap()).unwrap();
        std::os::unix::fs::symlink(&target, dir.state()).unwrap();
        let q = QuotaTracker::with_state_path(Some(dir.state()));
        assert_eq!(q.used("k"), 0, "symlink not loaded");
        q.reserve_limits(&[bucket("k", Some(10), None)], 4)
            .unwrap()
            .settle(4);
        q.persist(true);
        assert!(std::fs::symlink_metadata(dir.state())
            .unwrap()
            .file_type()
            .is_file());
        let kept: StateFile = serde_json::from_slice(&std::fs::read(&target).unwrap()).unwrap();
        assert_eq!(kept.entries[0].used, 9, "target untouched");
    }

    #[test]
    fn unwritable_state_path_only_logs() {
        let dir = TempDir::new();
        let q = QuotaTracker::with_state_path(Some(dir.0.join("missing").join(STATE_FILE)));
        q.reserve_limits(&[bucket("k", Some(10), None)], 4)
            .unwrap()
            .settle(4);
        q.persist(true);
        assert!(q.needs_save(), "retried later");
    }

    #[test]
    fn no_state_path_touches_no_files() {
        let q = QuotaTracker::new();
        q.reserve_limits(&[bucket("k", Some(10), None)], 4)
            .unwrap()
            .settle(4);
        assert!(!q.needs_save());
        q.persist(true);
    }

    fn chunk(v: serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn stream_meter_settles_with_usage() {
        let q = QuotaTracker::new();
        let mut m = StreamMeter::new(q.reserve("u", 1000, 10_000), 10);
        m.observe_chunk(&chunk(
            serde_json::json!({"choices":[{"delta":{"content":"abcd"}}]}),
        ));
        m.observe_chunk(&chunk(
            serde_json::json!({"choices":[],"usage":{"total_tokens":77}}),
        ));
        drop(m);
        assert_eq!(q.used("u"), 77);
    }

    /// ING-5: without a usage chunk the full reservation is charged, not a
    /// chars/2 estimate of the fields the meter happened to know.
    #[test]
    fn stream_meter_without_usage_charges_full_reservation() {
        let q = QuotaTracker::new();
        let mut m = StreamMeter::new(q.reserve("k", 1000, 10_000), 10);
        m.observe_chunk(&chunk(
            serde_json::json!({"choices":[{"delta":{"reasoning":"x".repeat(10)}}]}),
        ));
        drop(m);
        assert_eq!(q.used("k"), 1000);
    }

    /// Every string field of `delta` counts (`reasoning`, unknown fields,
    /// tool calls), so output beyond the reservation is charged.
    #[test]
    fn stream_meter_counts_every_delta_string() {
        let q = QuotaTracker::new();
        let mut m = StreamMeter::new(q.reserve("k", 100, 10_000), 10);
        let big = "y".repeat(1000);
        m.observe_chunk(&chunk(serde_json::json!({"choices":[
            {"delta":{"reasoning":big,"x_custom":{"a":[big]},
                      "tool_calls":[{"function":{"arguments":big}}]}}]})));
        drop(m);
        assert_eq!(q.used("k"), 10 + 1500);
    }
}
