//! Event sink extension point.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;

use crate::event::SecurityEvent;

/// Receives every [`SecurityEvent`].
///
/// Sinks are awaited inline (in registration order) before the client gets a
/// response, so implementations must be fast: enqueue (e.g. write an outbox
/// row or push to a channel) rather than doing network I/O.
#[async_trait]
pub trait EventSink: Send + Sync {
    fn name(&self) -> &'static str;
    async fn publish(&self, event: &SecurityEvent);
}

/// Logs events through `tracing` (default sink), one WARN line per event,
/// rate limited so an attack flood cannot become a log flood (and stall
/// the log consumer): per event kind and rule, the first
/// [`TracingSink::BURST`] events of every [`TracingSink::WINDOW`] are
/// logged in full; the rest are counted and summarized in one line
/// ("N similar security events not logged") once the window has passed.
/// First occurrences are never suppressed, and every event still reaches
/// the other sinks (history, notifier) unchanged.
///
/// The budget is process-wide (all `TracingSink`s write the same log).
/// Summaries are written by the next event or by
/// [`TracingSink::flush_suppressed`], which the binary calls periodically.
#[derive(Debug, Default, Clone, Copy)]
pub struct TracingSink;

impl TracingSink {
    /// Length of one rate-limit window.
    pub const WINDOW: Duration = Duration::from_secs(10);
    /// Events per kind and rule logged in full per window.
    pub const BURST: u32 = 5;

    /// Logs the summary of every finished window that suppressed events.
    pub fn flush_suppressed() {
        let summaries = limiter().flush(Instant::now(), false);
        log_summaries(&summaries);
    }

    /// Logs the summary of every window that suppressed events, finished
    /// or not (call at shutdown).
    pub fn flush_all_suppressed() {
        let summaries = limiter().flush(Instant::now(), true);
        log_summaries(&summaries);
    }
}

#[async_trait]
impl EventSink for TracingSink {
    fn name(&self) -> &'static str {
        "tracing"
    }

    async fn publish(&self, event: &SecurityEvent) {
        let rules: Vec<&str> = event.findings.iter().map(|f| f.rule_id.as_str()).collect();
        let key = LogKey {
            kind: event.kind.as_str(),
            rule: rules.first().copied().unwrap_or("-").to_string(),
        };
        let (log, summaries) = limiter().admit(key, Instant::now());
        log_summaries(&summaries);
        if !log {
            return;
        }
        tracing::warn!(
            target: "shield::event",
            event_id = %event.id,
            kind = event.kind.as_str(),
            severity = event.severity.as_str(),
            action = event.action.as_str(),
            stage = event.stage.as_str(),
            request_id = ?event.request_id,
            client_ip = %event.source.client_ip,
            key_id = ?event.source.key_id,
            shadow = event.shadow,
            rules = ?rules,
            "security event"
        );
    }
}

fn log_summaries(summaries: &[Suppressed]) {
    for s in summaries {
        tracing::warn!(
            target: "shield::event",
            kind = s.key.kind,
            rule = %s.key.rule,
            suppressed = s.count,
            window_s = s.window.as_secs(),
            "{} similar security events not logged (log rate limit: {} per kind and rule per {}s); \
             they were recorded and notified as usual",
            s.count,
            TracingSink::BURST,
            TracingSink::WINDOW.as_secs()
        );
    }
}

fn limiter() -> &'static LogLimiter {
    static LIMITER: OnceLock<LogLimiter> = OnceLock::new();
    LIMITER.get_or_init(|| LogLimiter::new(TracingSink::WINDOW, TracingSink::BURST, 1024))
}

/// Rate-limit key: event kind and first rule id.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct LogKey {
    kind: &'static str,
    rule: String,
}

/// Events of one key not logged in a finished window.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Suppressed {
    key: LogKey,
    count: u64,
    window: Duration,
}

#[derive(Debug)]
struct Slot {
    start: Instant,
    logged: u32,
    suppressed: u64,
}

/// Per-key fixed windows with a burst; constant memory per key, at most
/// `max_keys` keys (more distinct keys share one overflow key).
#[derive(Debug)]
struct LogLimiter {
    window: Duration,
    burst: u32,
    max_keys: usize,
    state: Mutex<LimiterState>,
}

#[derive(Debug, Default)]
struct LimiterState {
    slots: HashMap<LogKey, Slot>,
    last_sweep: Option<Instant>,
}

impl LogLimiter {
    fn new(window: Duration, burst: u32, max_keys: usize) -> Self {
        Self {
            window,
            burst,
            max_keys: max_keys.max(1),
            state: Mutex::new(LimiterState::default()),
        }
    }

    /// Whether to log an event with `key` at `now`, plus summaries of
    /// finished windows to log first.
    fn admit(&self, key: LogKey, now: Instant) -> (bool, Vec<Suppressed>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        if st
            .last_sweep
            .is_none_or(|t| now.saturating_duration_since(t) >= self.window)
        {
            self.sweep(&mut st, now, &mut out);
            st.last_sweep = Some(now);
        }
        let key = if st.slots.contains_key(&key) || st.slots.len() < self.max_keys {
            key
        } else {
            LogKey {
                kind: key.kind,
                rule: "(other)".into(),
            }
        };
        let window = self.window;
        let slot = st.slots.entry(key.clone()).or_insert(Slot {
            start: now,
            logged: 0,
            suppressed: 0,
        });
        if now.saturating_duration_since(slot.start) >= window {
            if slot.suppressed > 0 {
                out.push(Suppressed {
                    key,
                    count: slot.suppressed,
                    window: now.saturating_duration_since(slot.start),
                });
            }
            *slot = Slot {
                start: now,
                logged: 0,
                suppressed: 0,
            };
        }
        let log = slot.logged < self.burst;
        if log {
            slot.logged += 1;
        } else {
            slot.suppressed += 1;
        }
        (log, out)
    }

    /// Summaries of all finished windows (or of all windows with `all`);
    /// their keys are forgotten.
    fn flush(&self, now: Instant, all: bool) -> Vec<Suppressed> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        self.sweep_where(&mut st, now, all, &mut out);
        st.last_sweep = Some(now);
        out
    }

    fn sweep(&self, st: &mut LimiterState, now: Instant, out: &mut Vec<Suppressed>) {
        self.sweep_where(st, now, false, out);
    }

    fn sweep_where(
        &self,
        st: &mut LimiterState,
        now: Instant,
        all: bool,
        out: &mut Vec<Suppressed>,
    ) {
        st.slots.retain(|key, slot| {
            let age = now.saturating_duration_since(slot.start);
            if age < self.window && !all {
                return true;
            }
            if slot.suppressed > 0 {
                out.push(Suppressed {
                    key: key.clone(),
                    count: slot.suppressed,
                    window: age,
                });
            }
            false
        });
    }
}

/// Collects events in memory. Useful for tests and the admin "recent" view.
#[derive(Debug, Default, Clone)]
pub struct MemorySink {
    events: Arc<Mutex<Vec<SecurityEvent>>>,
}

impl MemorySink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn events(&self) -> Vec<SecurityEvent> {
        self.events.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn clear(&self) {
        if let Ok(mut g) = self.events.lock() {
            g.clear();
        }
    }
}

#[async_trait]
impl EventSink for MemorySink {
    fn name(&self) -> &'static str {
        "memory"
    }

    async fn publish(&self, event: &SecurityEvent) {
        if let Ok(mut g) = self.events.lock() {
            g.push(event.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(rule: &str) -> LogKey {
        LogKey {
            kind: "inbound.blocked",
            rule: rule.into(),
        }
    }

    #[test]
    fn first_events_are_logged_then_summarized() {
        let l = LogLimiter::new(Duration::from_secs(10), 3, 16);
        let t0 = Instant::now();
        let logged = (0..100)
            .filter(|i| l.admit(key("inj"), t0 + Duration::from_millis(*i)).0)
            .count();
        assert_eq!(logged, 3, "only the first BURST per window");
        // Another rule has its own budget.
        assert!(l.admit(key("pii"), t0).0);
        // Nothing to summarize before the window ends.
        assert!(l.flush(t0 + Duration::from_secs(5), false).is_empty());
        // Next window: the summary comes with the first new event.
        let (log, sums) = l.admit(key("inj"), t0 + Duration::from_secs(11));
        assert!(log);
        assert_eq!(sums.len(), 1, "{sums:?}");
        assert_eq!(sums[0].key, key("inj"));
        assert_eq!(sums[0].count, 97);
    }

    #[test]
    fn flush_reports_finished_windows_without_new_events() {
        let l = LogLimiter::new(Duration::from_secs(10), 1, 16);
        let t0 = Instant::now();
        for _ in 0..5 {
            l.admit(key("a"), t0);
        }
        l.admit(key("b"), t0);
        let sums = l.flush(t0 + Duration::from_secs(10), false);
        assert_eq!(sums.len(), 1, "only keys that suppressed something");
        assert_eq!((sums[0].key.rule.as_str(), sums[0].count), ("a", 4));
        // Reported once.
        assert!(l.flush(t0 + Duration::from_secs(30), false).is_empty());
        // At shutdown, unfinished windows are reported too.
        for _ in 0..3 {
            l.admit(key("c"), t0 + Duration::from_secs(40));
        }
        let at = t0 + Duration::from_secs(41);
        assert!(l.flush(at, false).is_empty());
        let sums = l.flush(at, true);
        assert_eq!((sums[0].key.rule.as_str(), sums[0].count), ("c", 2));
        // Fresh window after a flush: the first event is logged again.
        assert!(l.admit(key("a"), t0 + Duration::from_secs(31)).0);
    }

    #[test]
    fn distinct_keys_are_bounded() {
        let l = LogLimiter::new(Duration::from_secs(10), 1, 4);
        let t0 = Instant::now();
        for i in 0..1000 {
            l.admit(key(&format!("r{i}")), t0);
        }
        let st = l.state.lock().unwrap();
        assert!(st.slots.len() <= 5, "{}", st.slots.len());
    }
}
