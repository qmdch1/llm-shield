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
//! directory, removed again on any error, then rename; mode 0600; a
//! symlink at the target is replaced, never followed; see
//! [`crate::state_file`]) when something was charged, and the file is
//! loaded on start, after removing stale temp files a crash or full disk
//! left behind. After repeated write failures periodic writes back off (up
//! to 30 minutes) and are logged once per failure streak. Periods that
//! ended while the proxy was down are dropped on load; a missing, oversized
//! ([`MAX_STATE_READ`]), corrupt or foreign file is logged and ignored.
//! In-flight reservations are not persisted.
//!
//! In a cluster (`cluster.share.quotas`) the settled charges of every
//! instance are added to every instance's counters
//! ([`QuotaTracker::apply_shared`]): a bucket's budget covers the tokens
//! charged on all instances, up to the charges of the last hand-over
//! interval and the reservations in flight on the other instances. Charges
//! from a peer are persisted with the local ones.
//!
//! A peer entry counts at most [`peer_cap`] tokens: the largest budget
//! configured here times the number of instances (never more than
//! [`MAX_PEER_TOKENS`]). An entry above it is taken up to the cap and
//! counted as refused, and tokens from peers never raise a counter above
//! the cap either, so one entry cannot saturate a counter and the state
//! file never holds more from the peers than the cap.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, TryLockError};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use shield_config::QuotaConfig;
use shield_core::datetime::{Date, Month, UtcDateTime};

use crate::auth::KeyEntry;
use crate::share::{Share, SharedTokens};
use crate::state_file::{sweep_stale_tmp, write_atomic, FailureLog, SaveBackoff};

/// Name of the persisted state file (next to the history database).
pub(crate) const STATE_FILE: &str = "quota-state.json";
/// Largest state file read (a larger one is ignored).
pub(crate) const MAX_STATE_READ: u64 = 16 * 1024 * 1024;
const STATE_VERSION: u32 = 1;
use crate::share::MAX_PEER_TOKENS;

/// The most tokens one peer entry (and the peers' share of a counter) may
/// count here: the largest daily or monthly budget of any bucket
/// (`inbound.quota`, every `auth.keys[]` override) times `instances`,
/// capped at [`MAX_PEER_TOKENS`]; 0 when no bucket has a budget (nothing
/// here counts tokens then). No real bucket has a larger budget, so the
/// cap never lets a peer's genuine charges count less than they do.
pub(crate) fn peer_cap(cfg: &shield_config::Config, instances: usize) -> u64 {
    let q = &cfg.inbound.quota;
    let largest = [
        q.per_key_daily_tokens,
        q.per_key_monthly_tokens,
        q.per_user_daily_tokens,
        q.per_user_monthly_tokens,
    ]
    .into_iter()
    .chain(
        cfg.auth
            .keys
            .iter()
            .flat_map(|k| [k.daily_tokens, k.monthly_tokens]),
    )
    .flatten()
    .max()
    .unwrap_or(0);
    largest
        .saturating_mul(u64::try_from(instances.max(1)).unwrap_or(u64::MAX))
        .min(MAX_PEER_TOKENS)
}

#[derive(Default)]
struct Usage {
    day: Option<Date>,
    used: u64,
    /// First day of the month `month_used` belongs to.
    month: Option<Date>,
    month_used: u64,
    reserved: u64,
}

pub struct QuotaTracker {
    map: Mutex<HashMap<String, Usage>>,
    state_path: Option<PathBuf>,
    /// Counters changed since the last write.
    dirty: AtomicBool,
    /// Write failure streak and back-off (log once, not every minute).
    save_backoff: SaveBackoff,
    save_lock: Mutex<()>,
    /// Usage shared with the cluster's peers (`cluster.share.quotas`).
    share: OnceLock<Arc<Share>>,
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

/// The current UTC date.
fn today() -> Date {
    UtcDateTime::now().date()
}

/// First day of the month of `day`.
pub(crate) fn month_of(day: Date) -> Date {
    day.replace_day(1).unwrap_or(day)
}

/// First day of the month after the one of `day` (`None` past the
/// supported range of [`Date`]; callers also check
/// [`shield_core::datetime::date_in_range`]).
pub(crate) fn first_of_next_month(day: Date) -> Option<Date> {
    let (year, month) = match day.month() {
        Month::December => (day.year().checked_add(1)?, Month::January),
        m => (day.year(), m.next()),
    };
    Date::from_calendar_date(year, month, 1).ok()
}

#[derive(Serialize, Deserialize)]
struct StateFile {
    version: u32,
    entries: Vec<StateEntry>,
}

#[derive(Serialize, Deserialize)]
struct StateEntry {
    key: String,
    #[serde(with = "shield_core::datetime::serde_date")]
    day: Date,
    used: u64,
    #[serde(with = "shield_core::datetime::serde_date")]
    month: Date,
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
        if let Some(path) = &state_path {
            let removed = sweep_stale_tmp(path);
            if removed > 0 {
                tracing::info!(target: "shield::quota", removed, path = %path.display(), "removed stale quota state temp files");
            }
        }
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
            save_backoff: SaveBackoff::default(),
            save_lock: Mutex::new(()),
            share: OnceLock::new(),
        })
    }

    /// Reports settled charges to `share` (when it shares quotas).
    pub(crate) fn set_share(&self, share: Arc<Share>) {
        let _ = self.share.set(share);
    }

    /// Adds tokens a peer charged (`cluster.share.quotas`): to the day's
    /// counter when it is today here, to the month's when it is this
    /// month. Returns (applied, refused) entries; a bucket new here is not
    /// added beyond `max_keys` buckets. An entry counts at most `cap`
    /// tokens ([`peer_cap`]; one above it is taken up to the cap and
    /// counted as refused), and peers never raise a counter above `cap`.
    pub(crate) fn apply_shared(
        &self,
        entries: &[SharedTokens],
        max_keys: usize,
        cap: u64,
    ) -> (u32, u32) {
        let (mut applied, mut dropped) = (0u32, 0u32);
        let day = today();
        let month = month_of(day);
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        for t in entries {
            let this_day = t.day == day;
            let this_month = month_of(t.day) == month;
            if !this_month || t.tokens == 0 || cap == 0 {
                // A charge of an earlier month no longer counts anywhere;
                // without a budget here nothing counts tokens.
                dropped += 1;
                continue;
            }
            if !map.contains_key(&t.bucket) && map.len() >= max_keys {
                dropped += 1;
                continue;
            }
            let take = t.tokens.min(cap);
            // Peers raise a counter up to the cap, never beyond it (a
            // counter already above it from local charges stays).
            let add = |n: u64| n.max(n.saturating_add(take).min(cap));
            let u = Self::entry(&mut map, &t.bucket, day);
            if this_day {
                u.used = add(u.used);
            }
            u.month_used = add(u.month_used);
            if take < t.tokens {
                dropped += 1;
            } else {
                applied += 1;
            }
        }
        drop(map);
        if applied > 0 {
            self.dirty.store(true, Ordering::Release);
        }
        (applied, dropped)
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
    #[cfg(test)]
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
    fn entry<'a>(map: &'a mut HashMap<String, Usage>, key: &str, day: Date) -> &'a mut Usage {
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
        drop(map);
        if charge > 0 {
            self.dirty.store(true, Ordering::Release);
            if let Some(share) = self.share.get().filter(|s| s.quotas_on()) {
                for key in keys {
                    share.record_tokens(key, day, charge);
                }
            }
        }
    }

    // ------------------------------------------------------------ persistence

    /// Persistence is on and counters changed since the last write.
    pub(crate) fn needs_save(&self) -> bool {
        self.state_path.is_some() && self.dirty.load(Ordering::Acquire)
    }

    /// Writes the state file if counters changed (logs failures). With
    /// `wait` false (periodic writes), returns at once when another write
    /// is in progress, and after repeated failures skips writes for a
    /// growing interval (see [`SaveBackoff`]); a waiting write (shutdown)
    /// always tries.
    pub(crate) fn persist(&self, wait: bool) {
        self.persist_at(wait, Instant::now());
    }

    fn persist_at(&self, wait: bool, now: Instant) {
        if !wait && self.save_backoff.skip(now) {
            return;
        }
        match self.save(wait) {
            Ok(()) => {
                if self.save_backoff.succeeded() {
                    tracing::info!(target: "shield::quota", "quota state written again");
                }
            }
            Err(e) => {
                let path = self.state_path.as_deref().unwrap_or(Path::new(STATE_FILE));
                match self.save_backoff.failed(now) {
                    (n, FailureLog::BackingOff) => {
                        tracing::warn!(target: "shield::quota", path = %path.display(), error = %e, failures = n, "quota state writes keep failing; retrying less often (up to every 30m)");
                    }
                    (n, FailureLog::Repeat) => {
                        tracing::debug!(target: "shield::quota", path = %path.display(), error = %e, failures = n, "cannot write quota state");
                    }
                    (_, FailureLog::First) => {
                        tracing::warn!(target: "shield::quota", path = %path.display(), error = %e, "cannot write quota state (will retry)");
                    }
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
    /// The request's access trace: gets the token counts of the usage
    /// chunk (with or without a quota).
    trace: Option<std::sync::Arc<crate::access::Trace>>,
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
            trace: None,
        }
    }

    /// Reports the upstream's token counts to the request's access trace.
    pub(crate) fn traced(mut self, trace: Option<std::sync::Arc<crate::access::Trace>>) -> Self {
        self.trace = trace;
        self
    }

    /// Accounts one parsed upstream chunk (before any sanitizing).
    pub fn observe_chunk(&mut self, chunk: &serde_json::Map<String, serde_json::Value>) {
        if let Some(trace) = &self.trace {
            if let Some(usage) = chunk.get("usage").filter(|u| u.is_object()) {
                trace.set_usage_from(usage);
            }
        }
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

/// Charges shared between instances (`cluster.share.quotas`).
#[cfg(test)]
mod share_tests {
    use super::*;

    #[test]
    fn settled_charges_reach_the_peer_and_count_there() {
        let share = Arc::new(Share::default());
        share.enable(&shield_config::ClusterShareConfig::default(), 1);
        let a = QuotaTracker::new();
        a.set_share(share.clone());
        let b = QuotaTracker::new();
        let r = a.reserve("k", 100, 1000).unwrap();
        r.settle(60);
        let r = a.reserve("k", 100, 1000).unwrap();
        r.release();
        let u = share.drain();
        assert_eq!(u.tokens.len(), 1);
        assert_eq!((u.tokens[0].tokens, u.tokens[0].day), (60, today()));
        assert_eq!(b.apply_shared(&u.tokens, 100, 1000), (1, 0));
        assert_eq!((b.used("k"), b.used_month("k")), (60, 60));
        // The budget covers both instances' charges.
        assert!(b.reserve("k", 941, 1000).is_none());
        assert!(b.reserve("k", 940, 1000).is_some());
        // Applied charges are not reported again (no echo).
        assert!(share.drain().is_empty());
    }

    #[test]
    fn other_days_months_and_full_tables() {
        let b = QuotaTracker::new();
        let day = today();
        let entry = |bucket: &str, day: Date, tokens| SharedTokens {
            bucket: bucket.into(),
            day,
            tokens,
        };
        let yesterday = day.previous_day().unwrap_or(day);
        let old = Date::from_calendar_date(2000, Month::January, 1).unwrap();
        let (a, d) = b.apply_shared(
            &[
                entry("x", yesterday, 5),
                entry("x", old, 5),
                entry("y", day, 7),
                entry("z", day, 7),
            ],
            2,
            1000,
        );
        assert_eq!((a, d), (2, 2), "an old month and a third bucket");
        if month_of(yesterday) == month_of(day) {
            assert_eq!((b.used("x"), b.used_month("x")), (0, 5));
        }
        assert_eq!(b.used("y"), 7);
        // Without a budget here nothing is counted.
        assert_eq!(
            QuotaTracker::new().apply_shared(&[entry("y", day, 7)], 2, 0),
            (0, 1)
        );
    }

    /// One entry never counts more than the cap, and entries from peers
    /// never raise a counter (nor the state file) above it.
    #[test]
    fn peer_entries_are_capped() {
        let b = QuotaTracker::new();
        let day = today();
        let e = |tokens| SharedTokens {
            bucket: "k".into(),
            day,
            tokens,
        };
        assert_eq!(b.apply_shared(&[e(u64::MAX)], 10, 2000), (0, 1));
        assert_eq!((b.used("k"), b.used_month("k")), (2000, 2000));
        assert_eq!(b.apply_shared(&[e(500), e(500)], 10, 2000), (2, 0));
        assert_eq!((b.used("k"), b.used_month("k")), (2000, 2000));
        // Local charges still count above the cap.
        b.with("k", |u| u.used = 2500);
        b.apply_shared(&[e(10)], 10, 2000);
        assert_eq!(b.used("k"), 2500);
        let r = b.reserve("k", 10, u64::MAX).unwrap();
        r.settle(10);
        assert_eq!(b.used("k"), 2510);
    }

    #[test]
    fn the_cap_follows_the_largest_budget() {
        let cfg = |yaml: &str| {
            shield_config::Config::from_yaml_str(&format!(
                "upstream: {{ url: 'http://u' }}\n{yaml}"
            ))
            .unwrap()
        };
        assert_eq!(peer_cap(&cfg("auth: { required: false }\n"), 3), 0);
        let c = cfg(
            "inbound: { quota: { per_key_daily_tokens: 100, per_user_monthly_tokens: 400 } }\n\
             auth: { keys: [ { id: a, sha256: '0000000000000000000000000000000000000000000000000000000000000000', daily_tokens: 900 } ] }\n",
        );
        assert_eq!(peer_cap(&c, 1), 900);
        assert_eq!(peer_cap(&c, 3), 2700);
        let huge = cfg(
            "auth: { required: false }\ninbound: { quota: { per_key_monthly_tokens: 18446744073709551615 } }\n",
        );
        assert_eq!(peer_cap(&huge, 4), MAX_PEER_TOKENS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    /// Day / month of the counters and the quota `Retry-After` (next UTC
    /// midnight, first of the next UTC month) match the chrono based code
    /// at every instant of the golden calendar fixture (month and year
    /// ends, leap days, the last nanosecond of a day, pre-1970, year 9999
    /// and the end of the supported range).
    #[test]
    fn calendar_matches_the_chrono_fixture() {
        use shield_core::datetime::DateText;
        let rows: Vec<serde_json::Value> = serde_json::from_str(
            &std::fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../shield-core/tests/fixtures/time/quota_calendar.json"
            ))
            .unwrap(),
        )
        .unwrap();
        assert!(rows.len() > 300);
        for r in rows {
            let nanos = i128::from(r["secs"].as_i64().unwrap()) * 1_000_000_000
                + i128::from(r["nanos"].as_u64().unwrap());
            let now = UtcDateTime::from_unix_timestamp_nanos(nanos).unwrap();
            let day = now.date();
            assert_eq!(DateText(day).to_string(), r["today"], "{r}");
            assert_eq!(DateText(month_of(day)).to_string(), r["month"], "{r}");
            for (period, k) in [
                (QuotaPeriod::Daily, "daily_retry_s"),
                (QuotaPeriod::Monthly, "monthly_retry_s"),
            ] {
                let e = crate::error::ApiError::quota_exceeded_at(period, now);
                assert_eq!(e.retry_after_s, r[k].as_u64(), "{k} {r}");
            }
        }
    }

    /// `quota-state.json` text written by the chrono based code (golden
    /// fixture) reads back and is written again byte for byte; the relaxed
    /// date forms chrono read are still read; bad dates still make the file
    /// corrupt, with the same message.
    #[test]
    fn state_file_text_is_stable() {
        let golden = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/time/quota-state.json"
        ))
        .unwrap();
        let f: StateFile = serde_json::from_slice(&golden).unwrap();
        assert_eq!(f.entries.len(), 4);
        assert_eq!(serde_json::to_vec(&f).unwrap(), golden);
        let relaxed = br#"{"version":1,"entries":[{"key":"k","day":" 2025-1-2 ","used":1,"month":"2025 - 01 - 01","month_used":1}]}"#;
        let f: StateFile = serde_json::from_slice(relaxed).unwrap();
        assert_eq!(
            serde_json::to_string(&f).unwrap(),
            r#"{"version":1,"entries":[{"key":"k","day":"2025-01-02","used":1,"month":"2025-01-01","month_used":1}]}"#
        );
        for (day, msg) in [
            ("2025-02-30", "input is out of range at line 1 column 53"),
            ("2025-12-01T00:00:00Z", "trailing input at line 1 column 63"),
            (
                "20251201",
                "input contains invalid characters at line 1 column 51",
            ),
            ("", "premature end of input at line 1 column 43"),
        ] {
            let text = format!(
                r#"{{"version":1,"entries":[{{"key":"k","day":"{day}","used":1,"month":"2025-02-01","month_used":1}}]}}"#
            );
            let err = serde_json::from_str::<StateFile>(&text).err().unwrap();
            assert_eq!(err.to_string(), msg, "{day}");
        }
    }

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
        let old_day = day - shield_core::datetime::SignedDuration::days(40);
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

    fn tmp_files(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn stale_temp_files_are_swept_at_startup() {
        let dir = TempDir::new();
        for n in ["a1", "b2"] {
            std::fs::write(dir.0.join(format!("{STATE_FILE}.{n}.tmp")), b"partial").unwrap();
        }
        std::fs::write(dir.0.join("risk-state.json.x.tmp"), b"keep").unwrap();
        std::fs::create_dir(dir.0.join(format!("{STATE_FILE}.dir.tmp"))).unwrap();
        // Without a state path nothing is touched.
        let _ = QuotaTracker::with_state_path(None);
        assert_eq!(tmp_files(&dir.0).len(), 4);
        let _q = QuotaTracker::with_state_path(Some(dir.state()));
        assert_eq!(
            tmp_files(&dir.0),
            vec![
                format!("{STATE_FILE}.dir.tmp"),
                "risk-state.json.x.tmp".to_string()
            ]
        );
    }

    #[test]
    fn failed_writes_leave_no_temp_file_and_back_off() {
        let dir = TempDir::new();
        // The target is a directory: every rename fails.
        std::fs::create_dir(dir.state()).unwrap();
        let q = QuotaTracker::with_state_path(Some(dir.state()));
        q.reserve_limits(&[bucket("k", Some(10), None)], 4)
            .unwrap()
            .settle(4);
        let now = Instant::now();
        for i in 0..crate::state_file::BACKOFF_AFTER {
            q.persist_at(false, now + std::time::Duration::from_secs(u64::from(i)));
            assert!(tmp_files(&dir.0).is_empty(), "{:?}", tmp_files(&dir.0));
        }
        assert_eq!(q.save_backoff.failures(), crate::state_file::BACKOFF_AFTER);
        let retry = q.save_backoff.retry_at().expect("backing off");
        assert!(retry > now && retry - now <= crate::state_file::MAX_SAVE_BACKOFF);
        // Periodic writes are skipped while backing off...
        q.persist_at(false, now + std::time::Duration::from_secs(10));
        assert_eq!(q.save_backoff.failures(), crate::state_file::BACKOFF_AFTER);
        // ... a shutdown write still tries; nothing is lost.
        q.persist_at(true, now + std::time::Duration::from_secs(11));
        assert_eq!(
            q.save_backoff.failures(),
            crate::state_file::BACKOFF_AFTER + 1
        );
        assert!(q.needs_save());
        // Fixed: the next write succeeds and ends the streak.
        std::fs::remove_dir(dir.state()).unwrap();
        q.persist_at(true, now + std::time::Duration::from_secs(12));
        assert!(!q.needs_save());
        assert_eq!(q.save_backoff.failures(), 0);
        assert!(q.save_backoff.retry_at().is_none());
        assert!(tmp_files(&dir.0).is_empty());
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
