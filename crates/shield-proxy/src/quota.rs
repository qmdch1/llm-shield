//! Per-key (and optional per-user) daily token quota (in-memory, resets at
//! 00:00 UTC) (D68/D69).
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
    /// Every quota bucket charged (key, and key + user).
    keys: Vec<String>,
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

    #[cfg(test)]
    fn with<R>(&self, key: &str, f: impl FnOnce(&mut Usage) -> R) -> R {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        f(Self::entry(&mut map, key, today()))
    }

    /// Reserves `amount` tokens for `key` if it fits in `limit`.
    #[cfg(test)]
    pub fn reserve(self: &Arc<Self>, key: &str, amount: u64, limit: u64) -> Option<Reservation> {
        self.reserve_all(&[(key.to_string(), limit)], amount)
    }

    /// Reserves `amount` tokens in every `(bucket, limit)` if it fits in all
    /// of them (all or nothing, under one lock).
    pub fn reserve_all(
        self: &Arc<Self>,
        buckets: &[(String, u64)],
        amount: u64,
    ) -> Option<Reservation> {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let day = today();
        let fits = buckets.iter().all(|(key, limit)| {
            let u = Self::entry(&mut map, key, day);
            u.used.saturating_add(u.reserved).saturating_add(amount) <= *limit
        });
        if !fits {
            return None;
        }
        for (key, _) in buckets {
            Self::entry(&mut map, key, day).reserved += amount;
        }
        Some(Reservation {
            tracker: self.clone(),
            keys: buckets.iter().map(|(k, _)| k.clone()).collect(),
            amount,
            done: false,
        })
    }

    fn entry<'a>(map: &'a mut HashMap<String, Usage>, key: &str, day: NaiveDate) -> &'a mut Usage {
        let u = map.entry(key.to_string()).or_default();
        if u.day != Some(day) {
            u.day = Some(day);
            u.used = 0;
            // Reservations made before midnight are settled against the new day.
        }
        u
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

    fn finish(&self, keys: &[String], reserved: u64, charge: u64) {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let day = today();
        for key in keys {
            let u = Self::entry(&mut map, key, day);
            u.reserved = u.reserved.saturating_sub(reserved);
            u.used = u.used.saturating_add(charge);
        }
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
