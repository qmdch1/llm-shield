//! Bounds how many requests are inspected at the same time
//! (`inbound.inspect_concurrency`), with a fair wait for a free slot.
//!
//! Every CPU-bound inspection hop (normalization with the cheap detectors,
//! their raw-text fallback, the request-side DLP scan of a large request)
//! takes one [`Slot`] on the request task and moves it into the job, so
//! the slot comes back when the job really ends (also when the request
//! stopped waiting for it) or when the job is dropped without having run.
//! The guard model's pass is network I/O and holds none.
//!
//! # Who gets a slot
//!
//! A free slot is handed out at once while nobody waits. A slot that comes
//! back goes to the waiting principal that holds the fewest slots at that
//! moment; among equals the one that just gave the slot back comes last,
//! then the one whose oldest waiter arrived first. Within a principal:
//! first come, first served. So a client that fills every slot gets none
//! of the slots that come back while another client waits (also with a
//! single slot), and a client alone can use all of them.
//!
//! # No slot is lost or counted twice
//!
//! A grant is one step under the lock: the waiter leaves its queue and its
//! principal's count goes up. From then on the slot belongs to that
//! waiter; the message it is sent afterwards only wakes it. A wait that
//! ends, for whatever reason (woken, wait limit, the request's future
//! dropped), asks the queue under the same lock: still queued means no
//! slot was granted and the waiter is removed, not queued means the slot
//! is its own, to use or to give back. The lock is held for the
//! bookkeeping only; nothing is woken or dropped under it.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::sync::oneshot;

/// No slot came free within the wait limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Busy;

/// The inspection slots of one proxy, shared by its configuration
/// snapshots (see the module docs).
pub(crate) struct InspectGate {
    table: Mutex<Table>,
    busy: AtomicU64,
    waits: AtomicU64,
    wait_us: AtomicU64,
}

/// Invariant outside the lock: nobody waits while `out < limit`.
struct Table {
    limit: usize,
    /// Slots handed out (more than `limit` for a while after it was lowered).
    out: usize,
    waiting: usize,
    next_ticket: u64,
    /// Slots out per principal (no entry: none).
    held: HashMap<Arc<str>, usize>,
    /// Waiters per principal by arrival (no entry: none).
    queues: HashMap<Arc<str>, BTreeMap<u64, oneshot::Sender<()>>>,
}

impl Table {
    fn take(&mut self, who: &Arc<str>) {
        self.out += 1;
        *self.held.entry(who.clone()).or_default() += 1;
    }

    fn put_back(&mut self, who: &Arc<str>) {
        self.out = self.out.saturating_sub(1);
        if let Some(n) = self.held.get_mut(who) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.held.remove(who);
            }
        }
    }

    fn enqueue(&mut self, who: &Arc<str>, wake: oneshot::Sender<()>) -> u64 {
        let ticket = self.next_ticket;
        self.next_ticket += 1;
        self.queues
            .entry(who.clone())
            .or_default()
            .insert(ticket, wake);
        self.waiting += 1;
        ticket
    }

    /// Removes a waiter; `None` when it is not queued (any more).
    fn dequeue(&mut self, who: &Arc<str>, ticket: u64) -> Option<oneshot::Sender<()>> {
        let queue = self.queues.get_mut(who)?;
        let wake = queue.remove(&ticket)?;
        if queue.is_empty() {
            self.queues.remove(who);
        }
        self.waiting -= 1;
        Some(wake)
    }

    /// Grants the free slots to waiters. `from`: the principal that just
    /// gave one back. The caller wakes the returned waiters once the lock
    /// is released.
    #[must_use]
    fn grant(&mut self, from: Option<&Arc<str>>) -> Vec<oneshot::Sender<()>> {
        let mut granted = Vec::new();
        while self.waiting > 0 && self.out < self.limit {
            let next = self
                .queues
                .iter()
                .filter_map(|(who, q)| {
                    let oldest = *q.first_key_value()?.0;
                    let held = self.held.get(who).copied().unwrap_or(0);
                    Some(((held, from == Some(who), oldest), who))
                })
                .min_by_key(|(rank, _)| *rank)
                .map(|((_, _, oldest), who)| (who.clone(), oldest));
            let Some((who, ticket)) = next else { break };
            let Some(wake) = self.dequeue(&who, ticket) else {
                break;
            };
            self.take(&who);
            granted.push(wake);
        }
        granted
    }
}

fn wake(granted: Vec<oneshot::Sender<()>>) {
    for w in granted {
        // A waiter that left in the meantime found its slot granted and
        // used it or gave it back.
        let _ = w.send(());
    }
}

impl InspectGate {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            table: Mutex::new(Table {
                limit: limit.max(1),
                out: 0,
                waiting: 0,
                next_ticket: 0,
                held: HashMap::new(),
                queues: HashMap::new(),
            }),
            busy: AtomicU64::new(0),
            waits: AtomicU64::new(0),
            wait_us: AtomicU64::new(0),
        }
    }

    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A slot for `who`, waiting at most `wait` for one (`0`: not at all).
    pub(crate) async fn acquire(
        self: &Arc<Self>,
        who: &Arc<str>,
        wait: Duration,
    ) -> Result<Slot, Busy> {
        let (mut waiting, woken) = {
            let mut t = self.table();
            if t.waiting == 0 && t.out < t.limit {
                t.take(who);
                return Ok(self.slot(who));
            }
            if wait.is_zero() {
                self.busy.fetch_add(1, Ordering::Relaxed);
                return Err(Busy);
            }
            let (tx, rx) = oneshot::channel();
            let waiting = Waiting {
                gate: self,
                who,
                ticket: t.enqueue(who, tx),
                since: Instant::now(),
                over: false,
            };
            (waiting, rx)
        };
        let _ = tokio::time::timeout(wait, woken).await;
        // Woken or not: the queue knows whether the slot was granted.
        if waiting.end() {
            Ok(self.slot(who))
        } else {
            self.busy.fetch_add(1, Ordering::Relaxed);
            Err(Busy)
        }
    }

    /// The value for a slot already counted as taken by `who`.
    fn slot(self: &Arc<Self>, who: &Arc<str>) -> Slot {
        Slot {
            gate: self.clone(),
            who: who.clone(),
        }
    }

    fn give_back(&self, who: &Arc<str>) {
        let granted = {
            let mut t = self.table();
            t.put_back(who);
            t.grant(Some(who))
        };
        wake(granted);
    }

    /// Changes the number of slots (configuration reload; at least 1).
    /// More slots go to waiters at once; fewer take effect as slots come
    /// back.
    pub(crate) fn set_limit(&self, limit: usize) {
        let granted = {
            let mut t = self.table();
            t.limit = limit.max(1);
            t.grant(None)
        };
        wake(granted);
    }

    pub(crate) fn stats(&self) -> InspectSlotStats {
        let (slots, in_use, waiting) = {
            let t = self.table();
            (t.limit, t.out, t.waiting)
        };
        InspectSlotStats {
            slots,
            in_use,
            waiting,
            busy: self.busy.load(Ordering::Relaxed),
            waits: self.waits.load(Ordering::Relaxed),
            wait: Duration::from_micros(self.wait_us.load(Ordering::Relaxed)),
        }
    }
}

/// Counters of the inspection slots (`inbound.inspect_concurrency`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InspectSlotStats {
    /// Slots there are.
    pub slots: usize,
    /// Slots handed out now.
    pub in_use: usize,
    /// Inspections waiting for a slot now.
    pub waiting: usize,
    /// Inspections that got no slot within the wait limit, since start.
    pub busy: u64,
    /// Waits that ended (with a slot, at the wait limit, or because the
    /// client went away), since start.
    pub waits: u64,
    /// Time those waits took, in all.
    pub wait: Duration,
}

/// One inspection slot; given back when dropped.
pub(crate) struct Slot {
    gate: Arc<InspectGate>,
    who: Arc<str>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.gate.give_back(&self.who);
    }
}

/// A queued waiter. Dropped while it waits (the request's future was
/// dropped: the client went away), it leaves the queue, or gives the slot
/// it was granted back.
struct Waiting<'a> {
    gate: &'a InspectGate,
    who: &'a Arc<str>,
    ticket: u64,
    since: Instant,
    over: bool,
}

impl Waiting<'_> {
    /// Ends the wait. `true`: a slot was granted and is the caller's now.
    fn end(&mut self) -> bool {
        self.over = true;
        let us = u64::try_from(self.since.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.gate.waits.fetch_add(1, Ordering::Relaxed);
        self.gate.wait_us.fetch_add(us, Ordering::Relaxed);
        let left = self.gate.table().dequeue(self.who, self.ticket);
        left.is_none()
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if !self.over && self.end() {
            self.gate.give_back(self.who);
        }
    }
}

/// How one request takes slots: for whom, and how long it waits for each.
pub(crate) struct Admission<'a> {
    pub(crate) gate: &'a Arc<InspectGate>,
    pub(crate) who: Arc<str>,
    pub(crate) wait: Duration,
}

impl Admission<'_> {
    pub(crate) async fn slot(&self) -> Result<Slot, Busy> {
        self.gate.acquire(&self.who, self.wait).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    use rand::RngExt;

    const LONG: Duration = Duration::from_secs(60);

    fn who(s: &str) -> Arc<str> {
        s.into()
    }

    fn gate(limit: usize) -> Arc<InspectGate> {
        Arc::new(InspectGate::new(limit))
    }

    /// Everything given back and forgotten.
    fn assert_idle(g: &InspectGate) {
        let t = g.table();
        assert_eq!((t.out, t.waiting), (0, 0));
        assert!(t.held.is_empty(), "{:?}", t.held);
        assert!(t.queues.is_empty());
    }

    async fn until(what: &str, f: impl Fn() -> bool) {
        for _ in 0..20_000 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("timed out: {what}");
    }

    /// Queues one waiter (a task that reports `name` with its slot) and
    /// returns once it waits.
    async fn queue(
        g: &Arc<InspectGate>,
        who: &Arc<str>,
        name: String,
        tx: &tokio::sync::mpsc::UnboundedSender<(String, Slot)>,
    ) -> tokio::task::JoinHandle<()> {
        let before = g.stats().waiting;
        let (g2, who, tx) = (g.clone(), who.clone(), tx.clone());
        let h = tokio::spawn(async move {
            let slot = g2.acquire(&who, LONG).await.expect("a slot");
            let _ = tx.send((name, slot));
        });
        until("queued", || g.stats().waiting == before + 1).await;
        h
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn at_most_limit_slots_are_out() {
        for limit in [1, 2, 3, 7] {
            let g = gate(limit);
            let inside = Arc::new(AtomicUsize::new(0));
            let peak = Arc::new(AtomicUsize::new(0));
            let tasks: Vec<_> = (0..200)
                .map(|i| {
                    let (g, inside, peak) = (g.clone(), inside.clone(), peak.clone());
                    tokio::spawn(async move {
                        let me = who(&format!("p{}", i % 5));
                        let _slot = g.acquire(&me, LONG).await.expect("a slot");
                        let now = inside.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now, Ordering::SeqCst);
                        tokio::task::yield_now().await;
                        inside.fetch_sub(1, Ordering::SeqCst);
                    })
                })
                .collect();
            for t in tasks {
                t.await.unwrap();
            }
            let peak = peak.load(Ordering::SeqCst);
            assert!(peak <= limit, "{peak} of {limit}");
            assert_idle(&g);
        }
    }

    /// One principal holds every slot and has ten waiters: the next slot
    /// that comes back goes to the second principal, with one slot too.
    #[tokio::test]
    async fn a_principal_without_slots_goes_first() {
        for limit in [1, 2, 4] {
            let g = gate(limit);
            let (a, b) = (who("a"), who("b"));
            let mut held = Vec::new();
            for _ in 0..limit {
                held.push(g.acquire(&a, Duration::ZERO).await.expect("free"));
            }
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            for i in 0..10 {
                queue(&g, &a, format!("a{i}"), &tx).await;
            }
            queue(&g, &b, "b0".into(), &tx).await;
            drop(held.pop());
            let (name, slot) = rx.recv().await.unwrap();
            assert_eq!(name, "b0", "limit {limit}");
            drop(slot);
            // First come, first served within the principal.
            for i in 0..10 {
                let (name, _slot) = rx.recv().await.unwrap();
                assert_eq!(name, format!("a{i}"), "limit {limit}");
            }
            drop(held);
            assert_idle(&g);
        }
    }

    /// Fewest slots first, then the longest wait.
    #[tokio::test]
    async fn fewest_slots_then_oldest_waiter() {
        let g = gate(4);
        let [a, b, c, d] = ["a", "b", "c", "d"].map(who);
        let a1 = g.acquire(&a, Duration::ZERO).await.unwrap();
        let _a2 = g.acquire(&a, Duration::ZERO).await.unwrap();
        let _b = g.acquire(&b, Duration::ZERO).await.unwrap();
        let d1 = g.acquire(&d, Duration::ZERO).await.unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        for (w, name) in [(&a, "a"), (&b, "b"), (&c, "c1"), (&c, "c2")] {
            queue(&g, w, name.into(), &tx).await;
        }
        // c holds none.
        drop(a1);
        let (name, _c1) = rx.recv().await.unwrap();
        assert_eq!(name, "c1");
        // a, b and c hold one each: a's waiter is the oldest.
        drop(d1);
        let (name, a3) = rx.recv().await.unwrap();
        assert_eq!(name, "a");
        // Equal again, but a gave it back: b, the next oldest.
        drop(a3);
        let (name, _b2) = rx.recv().await.unwrap();
        assert_eq!(name, "b");
        assert_eq!(g.stats().waiting, 1);
    }

    #[tokio::test]
    async fn the_wait_limit_gives_busy_and_leaves_nobody_behind() {
        let g = gate(1);
        let (a, b) = (who("a"), who("b"));
        let slot = g.acquire(&a, Duration::ZERO).await.unwrap();
        assert!(g.acquire(&b, Duration::ZERO).await.is_err());
        let t = Instant::now();
        assert!(g.acquire(&b, Duration::from_millis(20)).await.is_err());
        assert!(t.elapsed() >= Duration::from_millis(20));
        let s = g.stats();
        assert_eq!(
            (s.slots, s.in_use, s.waiting, s.busy, s.waits),
            (1, 1, 0, 2, 1)
        );
        assert!(s.wait >= Duration::from_millis(20), "{:?}", s.wait);
        drop(slot);
        assert_idle(&g);
        drop(g.acquire(&b, Duration::ZERO).await.expect("free again"));
        assert_eq!(g.stats().waits, 1, "a free slot is no wait");
    }

    #[tokio::test]
    async fn a_dropped_waiter_loses_no_slot() {
        let g = gate(1);
        let (a, b) = (who("a"), who("b"));
        let slot = g.acquire(&a, Duration::ZERO).await.unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let gone = queue(&g, &b, "gone".into(), &tx).await;
        queue(&g, &b, "next".into(), &tx).await;
        gone.abort();
        let _ = gone.await;
        assert_eq!(g.stats().waiting, 1);
        drop(slot);
        let (name, slot) = rx.recv().await.unwrap();
        assert_eq!(name, "next");
        drop(slot);
        assert_idle(&g);
    }

    /// Dropped after the grant, before it ran again: the slot goes on to
    /// the next waiter. At the wait limit the granted slot is used.
    #[tokio::test]
    async fn a_waiter_dropped_at_the_grant_passes_the_slot_on() {
        use futures::FutureExt;
        let g = gate(1);
        let (a, b, c) = (who("a"), who("b"), who("c"));
        let slot = g.acquire(&a, Duration::ZERO).await.unwrap();
        let mut first = Box::pin(g.acquire(&b, LONG));
        let mut second = std::pin::pin!(g.acquire(&c, LONG));
        assert!(first.as_mut().now_or_never().is_none());
        assert!(second.as_mut().now_or_never().is_none());
        drop(slot);
        assert_eq!(g.stats().waiting, 1, "granted to the first");
        drop(first);
        assert_eq!(g.stats().waiting, 0, "passed on");
        let slot = second.as_mut().now_or_never().expect("ready").unwrap();
        assert_eq!(g.stats().in_use, 1);

        // Granted, then the wait limit passes before the waiter runs.
        let mut late = Box::pin(g.acquire(&b, Duration::from_millis(5)));
        assert!(late.as_mut().now_or_never().is_none());
        drop(slot);
        std::thread::sleep(Duration::from_millis(20));
        let slot = late.await.expect("the granted slot is used");
        assert_eq!(g.stats().busy, 0);
        drop(slot);
        assert_idle(&g);
    }

    /// Random grants, wait limits and dropped waiters, with the number of
    /// slots changing in between: never more slots out than the largest
    /// limit, and every slot is back at the end.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_slot_is_lost_or_doubled_under_random_interleavings() {
        const MOST: usize = 4;
        let g = gate(3);
        let inside = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let served = Arc::new(AtomicUsize::new(0));
        let tasks: Vec<_> = (0..24)
            .map(|i| {
                let (g, inside, peak, served) =
                    (g.clone(), inside.clone(), peak.clone(), served.clone());
                tokio::spawn(async move {
                    let me = who(&format!("p{}", i % 6));
                    for _ in 0..400 {
                        let (wait, patience, work, limit) = {
                            let mut r = rand::rng();
                            (
                                Duration::from_micros(r.random_range(0..1500)),
                                Duration::from_micros(r.random_range(0..1500)),
                                r.random_range(0..3u32),
                                r.random_range(0..40usize),
                            )
                        };
                        if (1..=MOST).contains(&limit) {
                            g.set_limit(limit);
                        }
                        // `patience` over: the future is dropped (the
                        // client went away), waiting or just granted.
                        let got = tokio::time::timeout(patience, g.acquire(&me, wait)).await;
                        let Ok(Ok(slot)) = got else { continue };
                        let now = inside.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now, Ordering::SeqCst);
                        served.fetch_add(1, Ordering::SeqCst);
                        for _ in 0..work {
                            tokio::task::yield_now().await;
                        }
                        inside.fetch_sub(1, Ordering::SeqCst);
                        drop(slot);
                    }
                })
            })
            .collect();
        for t in tasks {
            t.await.unwrap();
        }
        let peak = peak.load(Ordering::SeqCst);
        assert!(peak <= MOST, "{peak}");
        assert!(served.load(Ordering::SeqCst) > 0);
        assert_idle(&g);
        g.set_limit(2);
        let a = who("a");
        let _one = g.acquire(&a, Duration::ZERO).await.expect("at once");
        let _two = g.acquire(&a, Duration::ZERO).await.expect("at once");
        assert!(g.acquire(&a, Duration::ZERO).await.is_err());
    }

    #[tokio::test]
    async fn set_limit_up_and_down() {
        let g = gate(1);
        let a = who("a");
        let first = g.acquire(&a, Duration::ZERO).await.unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        for i in 0..3 {
            queue(&g, &a, format!("w{i}"), &tx).await;
        }
        // Up: two waiters are served at once, nothing came back.
        g.set_limit(3);
        let (n0, s0) = rx.recv().await.unwrap();
        let (n1, s1) = rx.recv().await.unwrap();
        assert_eq!((n0.as_str(), n1.as_str()), ("w0", "w1"));
        let s = g.stats();
        assert_eq!((s.slots, s.in_use, s.waiting), (3, 3, 1));
        // Down: the slots out stay out, and none is handed on until fewer
        // than the new limit are left.
        g.set_limit(1);
        drop(s0);
        drop(s1);
        let s = g.stats();
        assert_eq!((s.slots, s.in_use, s.waiting), (1, 1, 1));
        drop(first);
        let (name, slot) = rx.recv().await.unwrap();
        assert_eq!(name, "w2");
        assert!(g.acquire(&a, Duration::ZERO).await.is_err());
        drop(slot);
        assert_idle(&g);
        // Never zero slots.
        g.set_limit(0);
        assert_eq!(g.stats().slots, 1);
    }
}
