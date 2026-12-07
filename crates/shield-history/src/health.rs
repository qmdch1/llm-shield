//! Component health (degraded states, background task supervision) and
//! rate-limited logging helpers shared by the history, notify and admin
//! crates.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::task::JoinHandle;

/// Minimum time between two reports (log + event) of the same degraded
/// component with an unchanged reason.
const REPORT_EVERY: Duration = Duration::from_secs(3600);

/// "At most one line per interval" gate with a count of what was held back.
#[derive(Debug)]
pub struct LogThrottle {
    start: Instant,
    every_ms: u64,
    /// Millis since `start` of the last admitted line; `u64::MAX` before the first.
    last: AtomicU64,
    suppressed: AtomicU64,
}

impl LogThrottle {
    pub fn new(every: Duration) -> Self {
        Self {
            start: Instant::now(),
            every_ms: every.as_millis().min(u64::MAX as u128) as u64,
            last: AtomicU64::new(u64::MAX),
            suppressed: AtomicU64::new(0),
        }
    }

    /// `Some(n)` when a line may be written now (`n` were suppressed since
    /// the last one), `None` otherwise. Lock-free, never blocks.
    pub fn admit(&self) -> Option<u64> {
        let now = self.start.elapsed().as_millis().min(u64::MAX as u128 - 1) as u64;
        loop {
            let last = self.last.load(Ordering::Relaxed);
            if last != u64::MAX && now.saturating_sub(last) < self.every_ms {
                self.suppressed.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            if self
                .last
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return Some(self.suppressed.swap(0, Ordering::Relaxed));
            }
        }
    }
}

/// State of a supervised background task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Running,
    /// Crashed (panic or fatal error); restarting after a back-off.
    Restarting,
    Stopped,
}

/// One supervised task in [`HealthSnapshot`].
#[derive(Debug, Clone, Serialize)]
pub struct TaskSnapshot {
    pub name: String,
    pub state: TaskState,
    pub restarts: u64,
    pub last_error: Option<String>,
}

/// One degraded component in [`HealthSnapshot`].
#[derive(Debug, Clone, Serialize)]
pub struct DegradedComponent {
    pub component: String,
    pub reason: String,
    /// RFC 3339 time the component became degraded.
    pub since: String,
}

/// Serializable health view (admin `/admin/status`).
#[derive(Debug, Clone, Serialize)]
pub struct HealthSnapshot {
    /// No degraded component and every task running.
    pub ok: bool,
    pub degraded: Vec<DegradedComponent>,
    pub tasks: Vec<TaskSnapshot>,
}

#[derive(Debug)]
struct Degraded {
    reason: String,
    since: String,
    last_report: Instant,
}

#[derive(Debug)]
struct Task {
    state: TaskState,
    restarts: u64,
    last_error: Option<String>,
}

/// Shared health registry. Cheap to clone through `Arc`.
#[derive(Debug, Default)]
pub struct Health {
    degraded: Mutex<BTreeMap<String, Degraded>>,
    tasks: Mutex<BTreeMap<String, Task>>,
    /// Free space on the database volume is below the watermark.
    pub(crate) disk_low: AtomicBool,
}

impl Health {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Marks `component` degraded. Returns true when this should be
    /// reported now (new, reason changed, or last report an hour ago).
    pub fn set_degraded(&self, component: &str, reason: &str) -> bool {
        let mut g = self.degraded.lock().unwrap_or_else(|e| e.into_inner());
        match g.get_mut(component) {
            Some(d) if d.reason == reason && d.last_report.elapsed() < REPORT_EVERY => false,
            Some(d) => {
                d.reason = reason.to_string();
                d.last_report = Instant::now();
                true
            }
            None => {
                g.insert(
                    component.to_string(),
                    Degraded {
                        reason: reason.to_string(),
                        since: crate::clock::fmt_ts(shield_core::datetime::UtcDateTime::now()),
                        last_report: Instant::now(),
                    },
                );
                true
            }
        }
    }

    /// Clears a degraded component; true if it was degraded.
    pub fn clear(&self, component: &str) -> bool {
        self.degraded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(component)
            .is_some()
    }

    pub fn is_degraded(&self, component: &str) -> bool {
        self.degraded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(component)
    }

    /// True while free disk space is below the watermark.
    pub fn disk_low(&self) -> bool {
        self.disk_low.load(Ordering::Relaxed)
    }

    fn set_task(&self, name: &str, state: TaskState, error: Option<String>) {
        let mut g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        let t = g.entry(name.to_string()).or_insert(Task {
            state,
            restarts: 0,
            last_error: None,
        });
        if state == TaskState::Restarting {
            t.restarts += 1;
        }
        t.state = state;
        if error.is_some() {
            t.last_error = error;
        }
    }

    pub fn snapshot(&self) -> HealthSnapshot {
        let degraded: Vec<DegradedComponent> = self
            .degraded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(k, d)| DegradedComponent {
                component: k.clone(),
                reason: d.reason.clone(),
                since: d.since.clone(),
            })
            .collect();
        let tasks: Vec<TaskSnapshot> = self
            .tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(k, t)| TaskSnapshot {
                name: k.clone(),
                state: t.state,
                restarts: t.restarts,
                last_error: t.last_error.clone(),
            })
            .collect();
        HealthSnapshot {
            ok: degraded.is_empty() && tasks.iter().all(|t| t.state != TaskState::Restarting),
            degraded,
            tasks,
        }
    }
}

fn panic_message(e: &tokio::task::JoinError) -> String {
    if !e.is_panic() {
        return e.to_string();
    }
    // The payload is consumed by into_panic; JoinError only gives Display.
    let s = e.to_string();
    if s.is_empty() {
        "panic".into()
    } else {
        s
    }
}

/// Resolves when `stop` turns true. A dropped sender never stops the task
/// (dropping a handle without shutting down must not kill the writer).
async fn stopped(stop: &mut tokio::sync::watch::Receiver<bool>) {
    if stop.wait_for(|v| *v).await.map(|_| ()).is_err() {
        std::future::pending::<()>().await;
    }
}

/// Runs a background task under supervision: a panic or an `Err` exit is
/// logged, recorded in `health` and the task is started again with an
/// exponential back-off (1 s .. 60 s; reset after a minute of uptime).
/// `Ok(())` ends supervision. `make` builds a fresh task future for every
/// (re)start. When `stop` turns true the running task is aborted.
pub fn supervise<F, Fut>(
    name: &'static str,
    health: Arc<Health>,
    mut stop: tokio::sync::watch::Receiver<bool>,
    mut make: F,
) -> JoinHandle<()>
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = Result<(), String>> + Send + 'static,
{
    // Visible in the status right away, not only once the task first runs.
    health.set_task(name, TaskState::Running, None);
    tokio::spawn(async move {
        let mut backoff = Duration::from_secs(1);
        loop {
            if *stop.borrow() {
                health.set_task(name, TaskState::Stopped, None);
                return;
            }
            // (`borrow` guard dropped before any await.)
            health.set_task(name, TaskState::Running, None);
            let started = Instant::now();
            let mut task = tokio::spawn(make());
            let res = tokio::select! {
                r = &mut task => r,
                _ = stopped(&mut stop) => {
                    task.abort();
                    let _ = task.await;
                    health.set_task(name, TaskState::Stopped, None);
                    return;
                }
            };
            let err = match res {
                Ok(Ok(())) => {
                    health.set_task(name, TaskState::Stopped, None);
                    return;
                }
                Ok(Err(e)) => e,
                Err(e) if e.is_cancelled() => {
                    health.set_task(name, TaskState::Stopped, None);
                    return;
                }
                Err(e) => format!("panicked: {}", panic_message(&e)),
            };
            if started.elapsed() > Duration::from_secs(60) {
                backoff = Duration::from_secs(1);
            }
            tracing::error!(
                task = name,
                error = %err,
                restart_in_s = backoff.as_secs(),
                "background task failed; restarting"
            );
            metrics::counter!("shield_task_restarts_total", "task" => name).increment(1);
            health.set_task(name, TaskState::Restarting, Some(err));
            tokio::select! {
                _ = tokio::time::sleep(backoff) => {}
                _ = stopped(&mut stop) => {
                    health.set_task(name, TaskState::Stopped, None);
                    return;
                }
            }
            backoff = (backoff * 2).min(Duration::from_secs(60));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn throttle_counts_suppressed() {
        let t = LogThrottle::new(Duration::from_secs(3600));
        assert_eq!(t.admit(), Some(0));
        assert_eq!(t.admit(), None);
        assert_eq!(t.admit(), None);
        let t0 = LogThrottle::new(Duration::ZERO);
        assert_eq!(t0.admit(), Some(0));
        assert_eq!(t0.admit(), Some(0));
    }

    #[test]
    fn degraded_reports_once_per_reason() {
        let h = Health::new();
        assert!(h.set_degraded("db", "locked"));
        assert!(!h.set_degraded("db", "locked"));
        assert!(h.set_degraded("db", "read-only"));
        assert!(!h.snapshot().ok);
        assert!(h.clear("db"));
        assert!(!h.clear("db"));
        assert!(h.snapshot().ok);
    }

    #[tokio::test(start_paused = true)]
    async fn supervisor_restarts_after_panic() {
        let h = Health::new();
        let runs = Arc::new(AtomicUsize::new(0));
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);
        let r = runs.clone();
        let j = supervise("t", h.clone(), stop, move || {
            let n = r.fetch_add(1, Ordering::SeqCst);
            async move {
                if n == 0 {
                    panic!("boom");
                }
                if n == 1 {
                    return Err("db gone".to_string());
                }
                Ok(())
            }
        });
        j.await.unwrap();
        assert_eq!(runs.load(Ordering::SeqCst), 3);
        let s = h.snapshot();
        assert_eq!(s.tasks[0].restarts, 2);
        assert_eq!(s.tasks[0].state, TaskState::Stopped);
        assert!(s.tasks[0]
            .last_error
            .as_deref()
            .unwrap()
            .contains("db gone"));
    }
}
