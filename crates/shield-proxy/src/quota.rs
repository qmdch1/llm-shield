//! Per-key daily token quota (in-memory, resets at 00:00 UTC) (D68/D69).
//!
//! Before forwarding, a request reserves `input estimate + max_tokens x n`.
//! The reservation is settled with the upstream `usage.total_tokens` when
//! the response carries it; otherwise the full reservation is charged.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use chrono::{NaiveDate, Utc};

#[derive(Default)]
struct Usage {
    day: Option<NaiveDate>,
    used: u64,
    reserved: u64,
}

#[derive(Default)]
pub struct QuotaTracker {
    map: Mutex<HashMap<String, Usage>>,
}

/// An outstanding reservation. Dropping it charges the full reserved
/// amount; call [`Reservation::settle`] or [`Reservation::release`] to
/// charge something else.
pub struct Reservation {
    tracker: Arc<QuotaTracker>,
    key: String,
    amount: u64,
    done: bool,
}

fn today() -> NaiveDate {
    Utc::now().date_naive()
}

impl QuotaTracker {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn with<R>(&self, key: &str, f: impl FnOnce(&mut Usage) -> R) -> R {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let day = today();
        let u = map.entry(key.to_string()).or_default();
        if u.day != Some(day) {
            u.day = Some(day);
            u.used = 0;
            // Reservations made before midnight are settled against the new day.
        }
        f(u)
    }

    /// Reserves `amount` tokens for `key` if it fits in `limit`.
    pub fn reserve(self: &Arc<Self>, key: &str, amount: u64, limit: u64) -> Option<Reservation> {
        let ok = self.with(key, |u| {
            if u.used.saturating_add(u.reserved).saturating_add(amount) > limit {
                false
            } else {
                u.reserved += amount;
                true
            }
        });
        ok.then(|| Reservation {
            tracker: self.clone(),
            key: key.to_string(),
            amount,
            done: false,
        })
    }

    /// Tokens charged today (settled only).
    #[cfg(test)]
    pub fn used(&self, key: &str) -> u64 {
        self.with(key, |u| u.used)
    }

    /// Drops entries from previous days.
    pub fn housekeeping(&self) {
        let day = today();
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, u| u.day == Some(day) || u.reserved > 0);
    }

    fn finish(&self, key: &str, reserved: u64, charge: u64) {
        self.with(key, |u| {
            u.reserved = u.reserved.saturating_sub(reserved);
            u.used = u.used.saturating_add(charge);
        });
    }
}

impl Reservation {
    /// Charges the actual usage reported by the upstream.
    pub fn settle(mut self, actual: u64) {
        self.done = true;
        self.tracker.finish(&self.key, self.amount, actual);
    }

    /// Charges nothing (the upstream did not process the request).
    pub fn release(mut self) {
        self.done = true;
        self.tracker.finish(&self.key, self.amount, 0);
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.done {
            self.tracker.finish(&self.key, self.amount, self.amount);
        }
    }
}

/// Settles a streaming request's reservation from the SSE frames sent to
/// the client: `usage.total_tokens` when the stream carries it, otherwise
/// the input estimate plus ~2 output chars per token.
pub struct StreamMeter {
    reservation: Option<Reservation>,
    input_tokens: u64,
    line: Vec<u8>,
    out_chars: u64,
    usage: Option<u64>,
}

/// Longest SSE line the meter buffers; longer lines are skipped.
const MAX_LINE: usize = 1 << 20;

impl StreamMeter {
    pub fn new(reservation: Option<Reservation>, input_tokens: u64) -> Self {
        Self {
            reservation,
            input_tokens,
            line: Vec::new(),
            out_chars: 0,
            usage: None,
        }
    }

    pub fn observe(&mut self, bytes: &[u8]) {
        if self.reservation.is_none() {
            return;
        }
        for &b in bytes {
            if b == b'\n' {
                let line = std::mem::take(&mut self.line);
                self.line_done(&line);
            } else if self.line.len() < MAX_LINE {
                self.line.push(b);
            }
        }
    }

    fn line_done(&mut self, line: &[u8]) {
        let Some(data) = line.strip_prefix(b"data:") else {
            return;
        };
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(data.trim_ascii()) else {
            return;
        };
        if let Some(t) = v.pointer("/usage/total_tokens").and_then(|t| t.as_u64()) {
            self.usage = Some(t);
        }
        if let Some(choices) = v.get("choices").and_then(|c| c.as_array()) {
            for c in choices {
                for p in ["/delta/content", "/text", "/delta/reasoning_content"] {
                    if let Some(s) = c.pointer(p).and_then(|s| s.as_str()) {
                        self.out_chars += s.chars().count() as u64;
                    }
                }
                if let Some(t) = c.pointer("/delta/tool_calls") {
                    self.out_chars += t.to_string().len() as u64;
                }
            }
        }
    }
}

impl Drop for StreamMeter {
    fn drop(&mut self) {
        if let Some(r) = self.reservation.take() {
            let actual = self
                .usage
                .unwrap_or_else(|| self.input_tokens + self.out_chars.div_ceil(2));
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
    fn stream_meter_settles() {
        let q = QuotaTracker::new();
        let mut m = StreamMeter::new(q.reserve("k", 1000, 10_000), 10);
        m.observe(b"data: {\"choices\":[{\"delta\":{\"content\":\"abcd\"}}]}\n\nda");
        m.observe(b"ta: {\"choices\":[{\"delta\":{\"content\":\"ef\"}}]}\n\ndata: [DONE]\n\n");
        drop(m);
        assert_eq!(q.used("k"), 13);
        let mut m = StreamMeter::new(q.reserve("u", 1000, 10_000), 10);
        m.observe(b"data: {\"choices\":[],\"usage\":{\"total_tokens\":77}}\n\n");
        drop(m);
        assert_eq!(q.used("u"), 77);
    }
}
