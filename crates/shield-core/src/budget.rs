//! Cooperative CPU budget for inbound detection (docs/05 D114).
//!
//! The inbound pipeline (`shield-proxy`) runs normalization and the
//! detectors of a request as a job on a dedicated thread, and a deadline on
//! the request task cannot preempt that job: without help, a slow (not
//! exponential, just expensive) input keeps its thread busy long after the
//! request gave up. So the pipeline installs a [`Scope`] around each job, with
//! a deadline (`inbound.detector_timeout_ms`) and a byte allowance
//! (`inbound.detect_budget_bytes`, the text handed to the detectors), and
//! CPU-bound code on request text cooperates:
//!
//! * It calls [`check`] at loop granularity (per variant, per decode layer
//!   or chunk, per segment, every few KiB of a scan; [`Ticker`] spaces the
//!   checks of a tight loop) and, when it fails, stops early and returns
//!   whatever partial result it has. No error plumbing is needed: the
//!   [`Normalizer`](crate::Normalizer) and [`Detector`](crate::Detector)
//!   signatures are unchanged.
//! * The pipeline [`charge`]s the bytes of every text it hands to the
//!   detectors, reads [`exhausted`] after each step and reports a failure
//!   (an [`Exhausted`] converted into a [`DetectorError`]) that follows
//!   `failure_policy` exactly like a detector timeout.
//!
//! The state is thread-local and confined to the scope: code running
//! outside one (unit tests, benches, `inbound.action: off`) sees an
//! unlimited budget, and the previous state is restored when the scope is
//! dropped, also while unwinding from a panic. Exhaustion is sticky for the
//! rest of the scope, so nested loops unwind with one cheap check each.
//!
//! Cost: [`check`] is a thread-local read plus `Instant::now()` (tens of
//! nanoseconds) inside a scope and a thread-local read outside one. Call it
//! between steps, not per character.

use std::cell::Cell;
use std::fmt;
use std::marker::PhantomData;
use std::time::Instant;

use crate::detector::DetectorError;

/// Start of every [`Exhausted`] message (and of the [`DetectorError`] it
/// converts into).
pub const EXHAUSTED_PREFIX: &str = "detection budget exhausted";

/// Why a budget ran out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Exhausted {
    /// The deadline of the job passed (`inbound.detector_timeout_ms`).
    Deadline,
    /// More text to scan than the byte allowance
    /// (`inbound.detect_budget_bytes`).
    Bytes,
}

impl fmt::Display for Exhausted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Exhausted::Deadline => write!(f, "{EXHAUSTED_PREFIX}: deadline passed"),
            Exhausted::Bytes => write!(f, "{EXHAUSTED_PREFIX}: byte allowance used up"),
        }
    }
}

impl std::error::Error for Exhausted {}

impl From<Exhausted> for DetectorError {
    fn from(e: Exhausted) -> Self {
        DetectorError::Failed(e.to_string())
    }
}

/// True when `e` reports an exhausted budget (see [`Exhausted`]).
pub fn is_exhausted_error(e: &DetectorError) -> bool {
    matches!(e, DetectorError::Failed(m) if m.starts_with(EXHAUSTED_PREFIX))
}

#[derive(Debug, Clone, Copy)]
struct State {
    deadline: Option<Instant>,
    limit: usize,
    used: usize,
    exhausted: Option<Exhausted>,
}

thread_local! {
    static CURRENT: Cell<Option<State>> = const { Cell::new(None) };
}

fn get() -> Option<State> {
    CURRENT.try_with(Cell::get).ok().flatten()
}

fn set(s: Option<State>) {
    let _ = CURRENT.try_with(|c| c.set(s));
}

/// Marks the current budget exhausted (sticky) and returns the reason.
fn exhaust(mut s: State, why: Exhausted) -> Exhausted {
    s.exhausted = Some(why);
    set(Some(s));
    why
}

/// The budget of the current thread while alive; restores the previous one
/// (normally none) when dropped, including during a panic unwind. Not
/// `Send`: the budget belongs to the thread that entered it.
#[must_use = "the budget ends when the scope is dropped"]
#[derive(Debug)]
pub struct Scope {
    prev: Option<State>,
    _thread_bound: PhantomData<*const ()>,
}

impl Scope {
    /// Starts a budget on this thread: [`check`] fails from `deadline` on
    /// (`None`: no deadline), [`charge`] once more than `bytes` bytes were
    /// charged. A scope entered inside another replaces it until dropped.
    pub fn enter(deadline: Option<Instant>, bytes: usize) -> Self {
        let prev = get();
        set(Some(State {
            deadline,
            limit: bytes,
            used: 0,
            exhausted: None,
        }));
        Self {
            prev,
            _thread_bound: PhantomData,
        }
    }

    /// Moves the deadline (the next step of a job gets its own); the bytes
    /// charged so far and an exhaustion already seen stay.
    pub fn set_deadline(&self, deadline: Option<Instant>) {
        if let Some(mut s) = get() {
            s.deadline = deadline;
            set(Some(s));
        }
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        set(self.prev);
    }
}

/// `Err` once the current budget is exhausted (the deadline passed, or a
/// [`charge`] went over the allowance). Always `Ok` outside a [`Scope`].
pub fn check() -> Result<(), Exhausted> {
    let Some(s) = get() else {
        return Ok(());
    };
    if let Some(e) = s.exhausted {
        return Err(e);
    }
    match s.deadline {
        Some(d) if Instant::now() >= d => Err(exhaust(s, Exhausted::Deadline)),
        _ => Ok(()),
    }
}

/// Counts `bytes` of text about to be scanned against the allowance, then
/// [`check`]s. Always `Ok` outside a [`Scope`].
pub fn charge(bytes: usize) -> Result<(), Exhausted> {
    let Some(mut s) = get() else {
        return Ok(());
    };
    if let Some(e) = s.exhausted {
        return Err(e);
    }
    s.used = s.used.saturating_add(bytes);
    if s.used > s.limit {
        return Err(exhaust(s, Exhausted::Bytes));
    }
    set(Some(s));
    check()
}

/// Why the current budget ran out, if a [`check`] or [`charge`] already saw
/// it (does not read the clock).
pub fn exhausted() -> Option<Exhausted> {
    get().and_then(|s| s.exhausted)
}

/// True inside a [`Scope`].
pub fn active() -> bool {
    get().is_some()
}

/// Bytes charged in the current scope (0 outside one).
pub fn used() -> usize {
    get().map_or(0, |s| s.used)
}

/// Spaces out the [`check`]s of a tight loop: [`Ticker::tick`] checks once
/// per `every` units of work (iterations or bytes).
#[derive(Debug, Clone)]
pub struct Ticker {
    every: usize,
    pending: usize,
}

impl Ticker {
    pub const fn new(every: usize) -> Self {
        Self { every, pending: 0 }
    }

    /// One unit of work; see [`Ticker::tick_by`].
    pub fn tick(&mut self) -> Result<(), Exhausted> {
        self.tick_by(1)
    }

    /// Records `units` of work and [`check`]s once `every` have built up.
    pub fn tick_by(&mut self, units: usize) -> Result<(), Exhausted> {
        self.pending = self.pending.saturating_add(units);
        if self.pending < self.every {
            return Ok(());
        }
        self.pending = 0;
        check()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn far() -> Option<Instant> {
        Some(Instant::now() + Duration::from_secs(3600))
    }

    #[test]
    fn unlimited_outside_a_scope() {
        assert!(!active());
        assert_eq!(check(), Ok(()));
        assert_eq!(charge(usize::MAX), Ok(()));
        assert_eq!(exhausted(), None);
        assert_eq!(used(), 0);
    }

    #[test]
    fn deadline() {
        let scope = Scope::enter(Some(Instant::now() + Duration::from_millis(30)), 1 << 20);
        assert_eq!(check(), Ok(()));
        // Not seen until something checks.
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(exhausted(), None);
        assert_eq!(check(), Err(Exhausted::Deadline));
        // Sticky, also for charge and after moving the deadline.
        assert_eq!(exhausted(), Some(Exhausted::Deadline));
        assert_eq!(charge(1), Err(Exhausted::Deadline));
        scope.set_deadline(far());
        assert_eq!(check(), Err(Exhausted::Deadline));
        drop(scope);
        assert_eq!(check(), Ok(()));
    }

    #[test]
    fn set_deadline_moves_it() {
        let scope = Scope::enter(far(), 100);
        assert_eq!(charge(60), Ok(()));
        scope.set_deadline(Some(Instant::now()));
        assert_eq!(check(), Err(Exhausted::Deadline));
        assert_eq!(used(), 60);
        let none = Scope::enter(None, 1);
        assert_eq!(check(), Ok(()));
        drop(none);
    }

    #[test]
    fn bytes() {
        let _scope = Scope::enter(far(), 100);
        assert_eq!(charge(60), Ok(()));
        assert_eq!(charge(40), Ok(()));
        assert_eq!(used(), 100);
        assert_eq!(charge(1), Err(Exhausted::Bytes));
        assert_eq!(check(), Err(Exhausted::Bytes));
        assert_eq!(exhausted(), Some(Exhausted::Bytes));
        assert_eq!(charge(0), Err(Exhausted::Bytes));
    }

    #[test]
    fn nested_scope_restores_the_outer_one() {
        let outer = Scope::enter(far(), 10);
        assert_eq!(charge(5), Ok(()));
        {
            let _inner = Scope::enter(far(), 1000);
            assert_eq!(charge(500), Ok(()));
            assert_eq!(used(), 500);
        }
        assert_eq!(used(), 5);
        assert_eq!(charge(6), Err(Exhausted::Bytes));
        drop(outer);
        assert!(!active());
    }

    #[test]
    fn reset_after_panic() {
        let r = std::panic::catch_unwind(|| {
            let _scope = Scope::enter(Some(Instant::now()), 0);
            assert!(check().is_err());
            panic!("detector bug");
        });
        assert!(r.is_err());
        assert!(!active());
        assert_eq!(check(), Ok(()));
        assert_eq!(exhausted(), None);
    }

    #[test]
    fn scope_is_per_thread() {
        let _scope = Scope::enter(Some(Instant::now()), 0);
        assert!(check().is_err());
        std::thread::spawn(|| {
            assert!(!active());
            assert_eq!(check(), Ok(()));
        })
        .join()
        .unwrap();
    }

    #[test]
    fn ticker_spaces_checks() {
        let _scope = Scope::enter(Some(Instant::now()), usize::MAX);
        let mut t = Ticker::new(4);
        for _ in 0..3 {
            assert_eq!(t.tick(), Ok(()));
        }
        // Fourth unit: checks, and the deadline already passed.
        assert_eq!(t.tick(), Err(Exhausted::Deadline));
        let mut t = Ticker::new(1024);
        assert_eq!(t.tick_by(100), Ok(()));
        assert_eq!(t.tick_by(2000), Err(Exhausted::Deadline));
    }

    #[test]
    fn detector_error_conversion() {
        let e: DetectorError = Exhausted::Bytes.into();
        assert!(is_exhausted_error(&e));
        assert!(e.to_string().contains(EXHAUSTED_PREFIX));
        assert!(!is_exhausted_error(&DetectorError::Timeout));
        assert!(!is_exhausted_error(&DetectorError::Failed("boom".into())));
        assert_eq!(
            Exhausted::Deadline.to_string(),
            "detection budget exhausted: deadline passed"
        );
    }
}
