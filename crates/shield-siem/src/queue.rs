//! The bounded queue of one target: the oldest message makes room.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::Notify;

#[derive(Debug)]
pub(crate) struct Queue {
    state: Mutex<State>,
    capacity: usize,
    dropped: AtomicU64,
    /// Wakes the (single) sender task.
    pub(crate) ready: Notify,
}

#[derive(Debug, Default)]
struct State {
    waiting: VecDeque<Arc<str>>,
    /// Taken by the sender, not written yet. Overflow does not touch it.
    in_flight: Option<Arc<str>>,
}

impl Queue {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(State::default()),
            capacity: capacity.max(1),
            dropped: AtomicU64::new(0),
            ready: Notify::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Never waits; a full queue drops its oldest message.
    pub(crate) fn push(&self, message: String) {
        let message: Arc<str> = message.into();
        {
            let mut state = self.state();
            if state.waiting.len() >= self.capacity {
                state.waiting.pop_front();
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
            state.waiting.push_back(message);
        }
        self.ready.notify_one();
    }

    /// The message to write: the one in flight, else the oldest waiting one.
    pub(crate) fn take(&self) -> Option<Arc<str>> {
        let mut state = self.state();
        if state.in_flight.is_none() {
            state.in_flight = state.waiting.pop_front();
        }
        state.in_flight.clone()
    }

    /// The message being written, if any.
    pub(crate) fn in_flight(&self) -> Option<Arc<str>> {
        self.state().in_flight.clone()
    }

    /// Forgets the message in flight (written).
    pub(crate) fn done(&self) {
        self.state().in_flight = None;
    }

    /// Discards the message in flight without writing it (a udp datagram
    /// that could not be sent): counted in [`Self::dropped`] like an
    /// overflow, since it is lost the same way.
    pub(crate) fn give_up(&self) {
        if self.state().in_flight.take().is_some() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn len(&self) -> usize {
        let state = self.state();
        state.waiting.len() + usize::from(state.in_flight.is_some())
    }

    pub(crate) fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drain(q: &Queue) -> Vec<String> {
        std::iter::from_fn(|| {
            let m = q.take()?;
            q.done();
            Some(m.to_string())
        })
        .collect()
    }

    #[test]
    fn overflow_drops_the_oldest_and_counts() {
        let q = Queue::new(3);
        for i in 0..10 {
            q.push(i.to_string());
        }
        assert_eq!((q.len(), q.dropped()), (3, 7));
        assert_eq!(drain(&q), ["7", "8", "9"]);
        assert_eq!((q.len(), q.dropped()), (0, 7));
    }

    #[test]
    fn the_message_in_flight_is_kept_until_done() {
        let q = Queue::new(2);
        q.push("a".into());
        assert_eq!(q.take().as_deref(), Some("a"));
        for m in ["b", "c", "d"] {
            q.push(m.into());
        }
        // Retried first, whatever overflowed behind it.
        assert_eq!(q.take().as_deref(), Some("a"));
        assert_eq!((q.len(), q.dropped()), (3, 1));
        assert_eq!(drain(&q), ["a", "c", "d"]);
    }

    #[test]
    fn a_message_given_up_is_dropped() {
        let q = Queue::new(4);
        q.push("a".into());
        q.push("b".into());
        assert_eq!(q.take().as_deref(), Some("a"));
        q.give_up();
        assert_eq!((q.len(), q.dropped()), (1, 1));
        // Nothing in flight: nothing to count.
        q.give_up();
        assert_eq!(q.dropped(), 1);
        assert_eq!(drain(&q), ["b"]);
    }

    #[test]
    fn a_capacity_of_zero_keeps_one() {
        let q = Queue::new(0);
        q.push("a".into());
        q.push("b".into());
        assert_eq!(drain(&q), ["b"]);
    }
}
