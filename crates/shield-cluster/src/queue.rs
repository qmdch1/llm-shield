//! The bounded change queue of one peer: the oldest change makes room.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use tokio::sync::Notify;

#[derive(Debug)]
pub(crate) struct Queue<T> {
    state: Mutex<State<T>>,
    capacity: usize,
    dropped: AtomicU64,
    /// Wakes the (single) sender task.
    pub(crate) ready: Notify,
}

#[derive(Debug)]
struct State<T> {
    waiting: VecDeque<T>,
    /// Taken by the sender, not acknowledged yet. Overflow does not touch it.
    in_flight: Vec<T>,
}

impl<T: Clone> Queue<T> {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(State {
                waiting: VecDeque::new(),
                in_flight: Vec::new(),
            }),
            capacity: capacity.max(1),
            dropped: AtomicU64::new(0),
            ready: Notify::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State<T>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Never waits; a full queue drops its oldest waiting item.
    pub(crate) fn push(&self, item: T) {
        {
            let mut st = self.state();
            if st.waiting.len() >= self.capacity {
                st.waiting.pop_front();
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
            st.waiting.push_back(item);
        }
        self.ready.notify_one();
    }

    /// The batch to send: the one in flight, else up to `max` of the
    /// oldest waiting items.
    pub(crate) fn take(&self, max: usize) -> Vec<T> {
        let mut st = self.state();
        if st.in_flight.is_empty() {
            let n = st.waiting.len().min(max.max(1));
            let batch: Vec<T> = st.waiting.drain(..n).collect();
            st.in_flight = batch;
        }
        st.in_flight.clone()
    }

    /// The first `n` items in flight were delivered (or given up).
    pub(crate) fn done(&self, n: usize) {
        let mut st = self.state();
        let n = n.min(st.in_flight.len());
        st.in_flight.drain(..n);
    }

    /// The first item in flight, if any.
    pub(crate) fn first_in_flight(&self) -> Option<T> {
        self.state().in_flight.first().cloned()
    }

    /// Gives up the first item in flight without delivering it (counted
    /// in [`Self::dropped`]).
    pub(crate) fn give_up_first(&self) {
        let mut st = self.state();
        if !st.in_flight.is_empty() {
            st.in_flight.remove(0);
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn len(&self) -> usize {
        let st = self.state();
        st.waiting.len() + st.in_flight.len()
    }

    pub(crate) fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overflow_drops_the_oldest_and_counts() {
        let q = Queue::new(3);
        for i in 0..10 {
            q.push(i);
        }
        assert_eq!((q.len(), q.dropped()), (3, 7));
        assert_eq!(q.take(2), [7, 8]);
        q.done(2);
        assert_eq!(q.take(10), [9]);
        q.done(1);
        assert_eq!(q.len(), 0);
    }

    #[test]
    fn the_batch_in_flight_is_kept_until_done() {
        let q = Queue::new(2);
        q.push(1);
        q.push(2);
        assert_eq!(q.take(10), [1, 2]);
        for i in 3..6 {
            q.push(i);
        }
        // Retried first, whatever overflowed behind it.
        assert_eq!(q.take(10), [1, 2]);
        assert_eq!((q.len(), q.dropped()), (4, 1));
        q.done(1);
        assert_eq!(q.take(10), [2]);
        q.done(1);
        assert_eq!(q.take(10), [4, 5]);
    }
}
