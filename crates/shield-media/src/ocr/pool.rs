//! Bounded parallelism for the OCR work of one inspection.
//!
//! An inspection runs its independent pieces of work (detector tiles of
//! every pass, recogniser runs of one pass) on its own thread plus up to
//! `ocr.threads - 1` helper threads. Helpers come from one process-wide
//! budget of `available_parallelism / 4` threads (at least 1): one
//! inspection on an idle machine gets its full parallelism, while under
//! load, when the image slots of the proxy are all busy, most inspections
//! find the budget taken and run on their own thread, so the number of
//! OCR threads (and of detector runs in memory at the same time) stays
//! bounded by `concurrency + budget`.
//!
//! Results do not depend on the number of threads: jobs are independent
//! and their results are returned in job order.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::MediaError;

static IN_USE: AtomicUsize = AtomicUsize::new(0);

/// The process-wide helper budget.
pub(crate) fn budget() -> usize {
    static CAP: OnceLock<usize> = OnceLock::new();
    *CAP.get_or_init(|| {
        std::thread::available_parallelism()
            .map(|n| n.get() / 4)
            .unwrap_or(1)
            .max(1)
    })
}

/// Helper threads taken from the budget, returned on drop.
struct Helpers(usize);

impl Helpers {
    fn take(want: usize) -> Self {
        if want == 0 {
            return Self(0);
        }
        let cap = budget();
        let mut cur = IN_USE.load(Ordering::Relaxed);
        loop {
            let n = want.min(cap.saturating_sub(cur));
            if n == 0 {
                return Self(0);
            }
            match IN_USE.compare_exchange_weak(cur, cur + n, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return Self(n),
                Err(now) => cur = now,
            }
        }
    }
}

impl Drop for Helpers {
    fn drop(&mut self) {
        if self.0 > 0 {
            IN_USE.fetch_sub(self.0, Ordering::AcqRel);
        }
    }
}

/// Runs `job(0..n)` on the calling thread and up to `threads - 1` helpers,
/// in index order per thread (lower indices start first). Returns the
/// results in index order, or the error of the lowest failed index (jobs
/// not yet started are skipped after a failure).
pub(crate) fn run<T: Send>(
    threads: usize,
    n: usize,
    job: impl Fn(usize) -> Result<T, MediaError> + Sync,
) -> Result<Vec<T>, MediaError> {
    if n == 0 {
        return Ok(Vec::new());
    }
    let helpers = Helpers::take(threads.saturating_sub(1).min(n - 1));
    if helpers.0 == 0 {
        return (0..n).map(job).collect();
    }
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let slots: Vec<Mutex<Option<Result<T, MediaError>>>> =
        (0..n).map(|_| Mutex::new(None)).collect();
    let work = || loop {
        if failed.load(Ordering::Relaxed) {
            break;
        }
        let i = next.fetch_add(1, Ordering::Relaxed);
        if i >= n {
            break;
        }
        let r = job(i);
        if r.is_err() {
            failed.store(true, Ordering::Relaxed);
        }
        *slots[i].lock().unwrap_or_else(|p| p.into_inner()) = Some(r);
    };
    std::thread::scope(|s| {
        for _ in 0..helpers.0 {
            s.spawn(work);
        }
        work();
    });
    drop(helpers);
    let mut out = Vec::with_capacity(n);
    for slot in slots {
        match slot.into_inner().unwrap_or_else(|p| p.into_inner()) {
            Some(Ok(v)) => out.push(v),
            Some(Err(e)) => return Err(e),
            // Never started: indices are handed out in order, so a failed
            // (lower) index comes first and this is not reached.
            None => return Err(MediaError::Internal("OCR job skipped".into())),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_in_order_and_errors_propagate() {
        for threads in [1, 2, 5] {
            let v = run(threads, 50, |i| Ok(i * 2)).unwrap();
            assert_eq!(v, (0..50).map(|i| i * 2).collect::<Vec<_>>());
            let e = run(threads, 50, |i| {
                if i == 7 {
                    Err(MediaError::Internal("seven".into()))
                } else {
                    Ok(i)
                }
            })
            .unwrap_err();
            assert!(e.to_string().contains("seven"), "{e}");
        }
        assert!(run(4, 0, |_| Ok(())).unwrap().is_empty());
    }
}
