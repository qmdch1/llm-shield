//! [`Deadline`]: a point in time past which inspection gives up.
//!
//! All inspection is synchronous and CPU-bound. The proxy runs it in
//! `tokio::task::spawn_blocking` with its own timeout; that timeout cannot
//! stop the blocking thread, so the pipeline also checks the deadline
//! between steps (per frame, per pass, before every model run, per block of
//! rows in pixel loops) and returns
//! [`MediaError::DeadlineExceeded`](crate::MediaError::DeadlineExceeded).
//! The longest uninterruptible step is one model run (well under a second
//! at the default sizes) or one decode (bounded by the image limits).

use std::time::{Duration, Instant};

use crate::MediaError;

/// Deadline for one inspection. Cheap to copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deadline(Instant);

impl Deadline {
    pub fn new(at: Instant) -> Self {
        Self(at)
    }

    /// `Instant::now() + budget`.
    pub fn after(budget: Duration) -> Self {
        Self(Instant::now() + budget)
    }

    pub fn instant(self) -> Instant {
        self.0
    }

    /// Time left (zero when passed).
    pub fn remaining(self) -> Duration {
        self.0.saturating_duration_since(Instant::now())
    }

    /// `Err(DeadlineExceeded { stage })` once the deadline has passed.
    pub fn check(self, stage: &'static str) -> Result<(), MediaError> {
        if Instant::now() >= self.0 {
            Err(MediaError::DeadlineExceeded { stage })
        } else {
            Ok(())
        }
    }
}
