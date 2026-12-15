//! Restarts the background tasks of the replication (listener, senders,
//! comparisons) when they end unexpectedly (a panic): logged, counted in
//! the status, and started again after a back-off of 1 s doubling to
//! 60 s (reset after a minute without a panic). Replication must not stop
//! for good, nor silently, because one task failed.

use std::future::Future;
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::peer::{pause, Stop};

const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// A task that ran this long resets the back-off.
const STABLE: Duration = Duration::from_secs(60);

/// Aborts the task when dropped (the supervisor itself is aborted at the
/// end of a shutdown budget).
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Runs `make()` as a task of its own until it ends normally (shutdown);
/// after a panic `on_panic` gets the reason and the task is started again
/// after the back-off.
pub(crate) async fn supervise<F, Fut, P>(task: String, mut stop: Stop, mut make: F, mut on_panic: P)
where
    F: FnMut() -> Fut + Send,
    Fut: Future<Output = ()> + Send + 'static,
    P: FnMut(&str) + Send,
{
    let mut backoff = MIN_BACKOFF;
    loop {
        let started = Instant::now();
        let mut run = AbortOnDrop(tokio::spawn(make()));
        let res = (&mut run.0).await;
        drop(run);
        let err = match res {
            Ok(()) => return,
            Err(e) if e.is_cancelled() => return,
            Err(e) => e,
        };
        if started.elapsed() >= STABLE {
            backoff = MIN_BACKOFF;
        }
        let why = err.to_string();
        on_panic(&why);
        tracing::error!(
            task = %task,
            error = %why,
            restart_in_s = backoff.as_secs(),
            "cluster task failed; restarting it"
        );
        pause(backoff, &mut stop).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}
