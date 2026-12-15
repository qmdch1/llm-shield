//! Deadlines from configured durations and semaphore sizes from
//! configured counts, computed so that no value panics.
//!
//! `Instant + Duration` panics when the sum does not fit, and
//! `Semaphore::new` panics above [`Semaphore::MAX_PERMITS`]. The
//! configuration refuses such values, but the request and stream paths
//! must not depend on it: a deadline that does not fit is "far in the
//! future" (it never fires, as the configured value means), and a count
//! larger than a semaphore holds is that semaphore's maximum (no bound in
//! practice either).

use std::time::Duration;

use tokio::sync::Semaphore;

/// A deadline that does not fit is put this far ahead (about 30 years).
const FAR: Duration = Duration::from_secs(30 * 365 * 24 * 3600);

/// `at + d`, or a deadline far in the future when that does not fit.
pub(crate) fn after(at: tokio::time::Instant, d: Duration) -> tokio::time::Instant {
    at.checked_add(d)
        .or_else(|| at.checked_add(FAR))
        .unwrap_or(at)
}

/// [`after`] for `std::time::Instant`.
pub(crate) fn after_std(at: std::time::Instant, d: Duration) -> std::time::Instant {
    at.checked_add(d)
        .or_else(|| at.checked_add(FAR))
        .unwrap_or(at)
}

/// `n` permits, at most what a semaphore holds.
pub(crate) fn permits(n: usize) -> usize {
    n.min(Semaphore::MAX_PERMITS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extreme_values_do_not_panic() {
        let now = tokio::time::Instant::now();
        for d in [Duration::MAX, Duration::from_secs(u64::MAX), Duration::ZERO] {
            assert!(after(now, d) >= now);
            assert!(after_std(std::time::Instant::now(), d) >= std::time::Instant::now() - FAR);
        }
        assert!(after(now, Duration::MAX) > now + Duration::from_secs(3600 * 24 * 365));
        assert_eq!(
            after(now, Duration::from_secs(5)),
            now + Duration::from_secs(5)
        );
        assert_eq!(permits(usize::MAX), Semaphore::MAX_PERMITS);
        assert_eq!(permits(7), 7);
        let s = Semaphore::new(permits(usize::MAX));
        assert_eq!(s.available_permits(), Semaphore::MAX_PERMITS);
    }
}
