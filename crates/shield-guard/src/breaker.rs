//! Consecutive-failure circuit breaker.

use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct Breaker {
    threshold: u32,
    cooldown: Duration,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    failures: u32,
    open_until: Option<Instant>,
    /// The current open window was announced (see [`Breaker::announce`]).
    announced: bool,
}

impl Breaker {
    pub fn new(threshold: u32, cooldown: Duration) -> Self {
        Self {
            threshold: threshold.max(1),
            cooldown,
            state: Mutex::new(State::default()),
        }
    }

    /// True while calls must fail fast.
    pub fn is_open(&self) -> bool {
        let g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.open_until.is_some_and(|t| Instant::now() < t)
    }

    pub fn success(&self) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.failures = 0;
        g.open_until = None;
    }

    /// After the cooldown the counter is still at the threshold, so a single
    /// failed probe re-opens the breaker. Returns true when this failure
    /// (re)opened it.
    pub fn failure(&self) -> bool {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.failures = g.failures.saturating_add(1);
        if g.failures >= self.threshold {
            let now = Instant::now();
            let was_open = g.open_until.is_some_and(|t| now < t);
            g.open_until = Some(now + self.cooldown);
            if !was_open {
                g.announced = false;
                return true;
            }
        }
        false
    }

    /// True exactly once per open window (for the first fail-fast call),
    /// so the outage is reported loudly once instead of per request.
    pub fn announce(&self) -> bool {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let open = g.open_until.is_some_and(|t| Instant::now() < t);
        if open && !g.announced {
            g.announced = true;
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_and_recovers() {
        let b = Breaker::new(2, Duration::from_millis(20));
        assert!(!b.failure());
        assert!(!b.is_open());
        assert!(!b.announce());
        assert!(b.failure());
        assert!(b.is_open());
        assert!(b.announce());
        assert!(!b.announce());
        std::thread::sleep(Duration::from_millis(30));
        assert!(!b.is_open());
        b.failure();
        assert!(b.is_open());
        std::thread::sleep(Duration::from_millis(30));
        b.success();
        b.failure();
        assert!(!b.is_open());
    }
}
