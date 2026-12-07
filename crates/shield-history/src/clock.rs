//! Injectable wall clock (tests use [`ManualClock`] or [`TokioClock`]).

use std::sync::{Arc, Mutex};

use shield_core::datetime::{self, Date, Millis, Month, SignedDuration, Time, UtcDateTime};

/// Source of "now". All persisted timestamps go through a clock so that
/// retry schedules, block expiry and retention can be tested.
pub trait Clock: Send + Sync + 'static {
    fn now(&self) -> UtcDateTime;
}

pub type SharedClock = Arc<dyn Clock>;

/// `UtcDateTime::now()`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> UtcDateTime {
        UtcDateTime::now()
    }
}

/// `t + d` for a `std::time::Duration` (clamped, never panics).
fn add_std(t: UtcDateTime, d: std::time::Duration) -> UtcDateTime {
    datetime::saturating_add(
        t,
        datetime::duration_from_std(d).unwrap_or(SignedDuration::ZERO),
    )
}

/// Wall clock derived from `tokio::time::Instant`, so it follows
/// `tokio::time::pause()` / `advance()` in tests.
#[derive(Debug, Clone)]
pub struct TokioClock {
    base: UtcDateTime,
    start: tokio::time::Instant,
}

impl TokioClock {
    pub fn new() -> Self {
        Self {
            base: UtcDateTime::now(),
            start: tokio::time::Instant::now(),
        }
    }
}

impl Default for TokioClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for TokioClock {
    fn now(&self) -> UtcDateTime {
        add_std(self.base, tokio::time::Instant::now() - self.start)
    }
}

/// A clock that only moves when told to.
#[derive(Debug, Clone)]
pub struct ManualClock(Arc<Mutex<UtcDateTime>>);

impl ManualClock {
    pub fn new(start: UtcDateTime) -> Self {
        Self(Arc::new(Mutex::new(start)))
    }

    /// Starts at a fixed, millisecond-aligned instant (2026-12-01T09:00:00Z).
    pub fn fixed() -> Self {
        let day = Date::from_calendar_date(2026, Month::December, 1).unwrap();
        Self::new(UtcDateTime::new(day, Time::from_hms(9, 0, 0).unwrap()))
    }

    pub fn advance(&self, d: std::time::Duration) {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        *g = add_std(*g, d);
    }

    pub fn set(&self, t: UtcDateTime) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = t;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> UtcDateTime {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Unix milliseconds (rounded down).
pub fn to_ms(t: UtcDateTime) -> i64 {
    datetime::unix_millis(t)
}

/// The instant of unix milliseconds `ms`; the epoch when out of range.
pub fn from_ms(ms: i64) -> UtcDateTime {
    datetime::from_unix_millis(ms).unwrap_or(UtcDateTime::UNIX_EPOCH)
}

/// Fixed-width RFC 3339 with milliseconds (`2026-12-01T09:12:33.120Z`).
pub fn fmt_ts(t: UtcDateTime) -> String {
    Millis(t).to_string()
}

pub fn fmt_ms(ms: i64) -> String {
    fmt_ts(from_ms(ms))
}
