//! The server's idle clock of web console sessions
//! (`admin.console.idle_minutes`).
//!
//! The page signs itself out after `idle_minutes` without input, but a page
//! can only enforce what its own scripts do: a tab whose timers stopped, or
//! a page changed on the administrator's machine, keeps sending requests.
//! The admin API therefore keeps a clock of its own for every console
//! session and refuses the session's requests once it has run out.
//!
//! # What a console session is
//!
//! A console request is one that carries `X-Shield-Console`
//! ([`crate::console::CONSOLE_HEADER`]; the browser guard lets a browser's
//! request through only with it). The page also sends
//! `X-Shield-Console-Session` ([`SESSION_HEADER`]): 32 lowercase hex digits
//! drawn from the browser's random generator at sign-in and kept, like the
//! token, in the tab's memory only. It is no credential (the token and the
//! second factor still decide everything): it only tells two sign-ins of the
//! same token apart, so that a sign-in after an idle sign-out starts a new
//! clock while the old session stays refused.
//!
//! The clock is keyed by the token (its id and hash: a replaced token starts
//! new clocks) and the session id. A request of a known session that is
//! past its limit is refused with 401 `{"error":"console_idle"}`, and the
//! token's second-factor session from the request's address ends with it:
//! a token with a second factor then needs a new one-time code, whatever
//! the page does. A console request without a well-formed session id is
//! refused with 401 `{"error":"console_session_required"}`. Neither counts
//! as a failed login; both are audited as `denied console_idle` /
//! `denied console_session_required`.
//!
//! # What counts as activity
//!
//! The server cannot see keyboard or pointer input. The page reports it:
//! every console request carries `X-Shield-Console-Idle` ([`IDLE_HEADER`]),
//! the whole seconds since the administrator's last input. The clock moves
//! to `now - idle` when that is later than what it holds (never into the
//! future, never back). A request without the header, or with a malformed
//! one, moves nothing: the page's own refreshes do report a growing idle
//! time, so they keep nothing alive. The page sends a `GET /admin/whoami`
//! within 30 seconds of input when it has sent nothing else, so input the
//! server has not heard of is never older than that.
//!
//! The clock only moves for requests that pass every check (token, its
//! networks, second factor, role); the check itself runs before the second
//! factor, so an expired console session never uses an open second-factor
//! session.
//!
//! # Limits
//!
//! At most [`MAX_SESSIONS`] sessions are held; when full, the session whose
//! last request is oldest is forgotten (a forgotten session id that comes
//! back starts a new clock; its token's second-factor session, if any, was
//! already ended when the session went idle). Memory only: a restart
//! forgets every clock (and every second-factor session). Requests without
//! `X-Shield-Console` (the `shield` commands, scripts) have no idle clock:
//! the token's expiry and `admin.mfa.session_minutes` are their limits.

use std::collections::HashMap;

use axum::http::HeaderMap;
use sha2::{Digest, Sha256};
use shield_core::datetime::{self, SignedDuration, UtcDateTime};

/// Header with the console session id (32 lowercase hex digits).
pub const SESSION_HEADER: &str = "x-shield-console-session";
/// Header with the whole seconds since the administrator's last input.
pub const IDLE_HEADER: &str = "x-shield-console-idle";
/// `error` of a 401: the console session ran out of time.
pub const CONSOLE_IDLE: &str = "console_idle";
/// `error` of a 401: a console request without a session id.
pub const CONSOLE_SESSION_REQUIRED: &str = "console_session_required";

/// Console sessions held at once.
pub const MAX_SESSIONS: usize = 1024;
/// Largest idle time taken from [`IDLE_HEADER`] (a larger one is treated
/// like this: the session is idle anyway).
const MAX_REPORTED_IDLE_SECS: u64 = 7 * 24 * 3600;
/// Length of a session id.
const SESSION_ID_LEN: usize = 32;

/// The console session id of a request: `None` without one or with a
/// malformed one (not exactly one header of 32 lowercase hex digits).
pub(crate) fn session_id(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(SESSION_HEADER).iter();
    let v = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let s = v.to_str().ok()?;
    (s.len() == SESSION_ID_LEN && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then_some(s)
}

/// The reported seconds since the last input: `None` without the header or
/// with a malformed one (not exactly one header of 1 to 9 ASCII digits).
pub(crate) fn reported_idle(headers: &HeaderMap) -> Option<u64> {
    let mut values = headers.get_all(IDLE_HEADER).iter();
    let v = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let s = v.to_str().ok()?;
    if s.is_empty() || s.len() > 9 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok().map(|n| n.min(MAX_REPORTED_IDLE_SECS))
}

/// The key of a session: the token (id and hash) and the session id, hashed
/// so the table holds no token material.
pub(crate) fn key(token_id: &str, token_sha256: &[u8; 32], session: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"shield-console-idle\0");
    h.update(token_sha256);
    h.update(token_id.as_bytes());
    h.update(b"\0");
    h.update(session.as_bytes());
    h.finalize().into()
}

struct Entry {
    /// The administrator's last input as the server knows it.
    activity: UtcDateTime,
    /// The last request of the session (eviction order).
    seen: UtcDateTime,
    /// The session ran out: its requests stay refused.
    ended: bool,
}

/// The idle clocks of console sessions.
#[derive(Default)]
pub(crate) struct IdleTable {
    sessions: HashMap<[u8; 32], Entry>,
}

/// What [`IdleTable::check`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdleCheck {
    /// The session is within its limit (a new session starts now).
    Live,
    /// The session ran out now, at this request.
    Expired,
    /// The session ran out before.
    Ended,
}

impl IdleTable {
    /// Checks the session `key` at `now` against `limit` without moving its
    /// clock (a session seen for the first time starts at `now`).
    pub(crate) fn check(
        &mut self,
        key: [u8; 32],
        now: UtcDateTime,
        limit: SignedDuration,
    ) -> IdleCheck {
        if !self.sessions.contains_key(&key) && self.sessions.len() >= MAX_SESSIONS {
            let oldest = self
                .sessions
                .iter()
                .min_by_key(|(_, e)| e.seen)
                .map(|(k, _)| *k);
            if let Some(k) = oldest {
                self.sessions.remove(&k);
            }
        }
        let e = self.sessions.entry(key).or_insert(Entry {
            activity: now,
            seen: now,
            ended: false,
        });
        e.seen = e.seen.max(now);
        if e.ended {
            return IdleCheck::Ended;
        }
        // A clock set back does not make a session younger than it was:
        // `now - activity` is negative and the session is live.
        if now >= datetime::saturating_add(e.activity, limit) {
            e.ended = true;
            return IdleCheck::Expired;
        }
        IdleCheck::Live
    }

    /// Moves the clock of a live session `key` to the input `idle_secs`
    /// before `now` (never back, never past `now`).
    pub(crate) fn touch(&mut self, key: &[u8; 32], now: UtcDateTime, idle_secs: Option<u64>) {
        let Some(e) = self.sessions.get_mut(key) else {
            return;
        };
        if e.ended {
            return;
        }
        if let Some(secs) = idle_secs {
            let secs = i64::try_from(secs).unwrap_or(i64::MAX);
            let input = datetime::saturating_sub(now, SignedDuration::seconds(secs));
            if input > e.activity && input <= now {
                e.activity = input;
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.sessions.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn t0() -> UtcDateTime {
        datetime::parse_rfc3339("2026-01-01T00:00:00Z").unwrap()
    }

    fn at(secs: i64) -> UtcDateTime {
        datetime::saturating_add(t0(), SignedDuration::seconds(secs))
    }

    fn hdrs(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    const SID: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn session_ids_are_32_lowercase_hex_digits_once() {
        assert_eq!(session_id(&hdrs(&[(SESSION_HEADER, SID)])), Some(SID));
        for bad in [
            "",
            "0123456789ABCDEF0123456789ABCDEF",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "0123456789abcdef0123456789abcdeg",
        ] {
            assert_eq!(session_id(&hdrs(&[(SESSION_HEADER, bad)])), None, "{bad:?}");
        }
        assert_eq!(session_id(&hdrs(&[])), None);
        assert_eq!(
            session_id(&hdrs(&[(SESSION_HEADER, SID), (SESSION_HEADER, SID)])),
            None
        );
    }

    #[test]
    fn reported_idle_is_digits_once_and_bounded() {
        assert_eq!(reported_idle(&hdrs(&[(IDLE_HEADER, "0")])), Some(0));
        assert_eq!(reported_idle(&hdrs(&[(IDLE_HEADER, "42")])), Some(42));
        assert_eq!(
            reported_idle(&hdrs(&[(IDLE_HEADER, "999999999")])),
            Some(MAX_REPORTED_IDLE_SECS)
        );
        for bad in ["", "-1", "1.5", "1e3", " 1", "1234567890", "x"] {
            assert_eq!(reported_idle(&hdrs(&[(IDLE_HEADER, bad)])), None, "{bad:?}");
        }
        assert_eq!(
            reported_idle(&hdrs(&[(IDLE_HEADER, "1"), (IDLE_HEADER, "1")])),
            None
        );
    }

    #[test]
    fn keys_differ_by_token_and_session() {
        let a = key("kim", &[1; 32], SID);
        assert_ne!(a, key("kim", &[2; 32], SID));
        assert_ne!(a, key("lee", &[1; 32], SID));
        assert_ne!(a, key("kim", &[1; 32], &SID.replace('0', "1")));
    }

    #[test]
    fn a_session_runs_out_after_the_limit_without_reported_input() {
        let mut t = IdleTable::default();
        let k = key("kim", &[1; 32], SID);
        let limit = SignedDuration::minutes(10);
        assert_eq!(t.check(k, at(0), limit), IdleCheck::Live);
        // Requests without input (refreshes) keep nothing alive.
        t.touch(&k, at(300), Some(300));
        t.touch(&k, at(500), None);
        assert_eq!(t.check(k, at(599), limit), IdleCheck::Live);
        assert_eq!(t.check(k, at(600), limit), IdleCheck::Expired);
        // It stays refused, also with input reported afterwards.
        t.touch(&k, at(601), Some(0));
        assert_eq!(t.check(k, at(601), limit), IdleCheck::Ended);
        // A new session id of the same token starts a new clock.
        let k2 = key("kim", &[1; 32], &SID.replace('0', "2"));
        assert_eq!(t.check(k2, at(602), limit), IdleCheck::Live);
    }

    #[test]
    fn reported_input_moves_the_clock_forward_only() {
        let mut t = IdleTable::default();
        let k = key("kim", &[1; 32], SID);
        let limit = SignedDuration::minutes(10);
        assert_eq!(t.check(k, at(0), limit), IdleCheck::Live);
        t.touch(&k, at(500), Some(20)); // input at 480
        assert_eq!(t.check(k, at(1079), limit), IdleCheck::Live);
        // An older input does not move it back.
        t.touch(&k, at(1000), Some(900));
        assert_eq!(t.check(k, at(1079), limit), IdleCheck::Live);
        assert_eq!(t.check(k, at(1080), limit), IdleCheck::Expired);
    }

    #[test]
    fn the_clock_never_moves_into_the_future() {
        let mut t = IdleTable::default();
        let k = key("kim", &[1; 32], SID);
        let limit = SignedDuration::minutes(1);
        assert_eq!(t.check(k, at(0), limit), IdleCheck::Live);
        // Input "0 seconds ago" at 30 s: activity 30, never later than now.
        t.touch(&k, at(30), Some(0));
        assert_eq!(t.check(k, at(89), limit), IdleCheck::Live);
        assert_eq!(t.check(k, at(90), limit), IdleCheck::Expired);
    }

    #[test]
    fn the_table_is_bounded_and_forgets_the_least_recent_session() {
        let mut t = IdleTable::default();
        let limit = SignedDuration::minutes(10);
        for i in 0..MAX_SESSIONS {
            let k = key("kim", &[1; 32], &format!("{i:032x}"));
            assert_eq!(t.check(k, at(i as i64), limit), IdleCheck::Live);
        }
        assert_eq!(t.len(), MAX_SESSIONS);
        let newest = key("kim", &[1; 32], &format!("{:032x}", MAX_SESSIONS));
        t.check(newest, at(5000), limit);
        assert_eq!(t.len(), MAX_SESSIONS);
        // Session 0 (the least recent) was dropped: it starts again.
        let first = key("kim", &[1; 32], &format!("{:032x}", 0));
        assert!(!t.sessions.contains_key(&first));
    }
}
