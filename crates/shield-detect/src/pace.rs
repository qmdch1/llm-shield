//! Detection budget checks inside one linear pass over a text.
//!
//! A pass over every character of a large text takes tens of milliseconds:
//! one of them past the deadline is harmless, a dozen in a row is not.
//! [`pieces`] serves the passes that read characters one after the other,
//! [`steps`] those that move an index and [`Pace`] those that go from line to
//! line or from match to match. All of them stop the pass at the next
//! [`STEP_BYTES`] once the budget is exhausted; what it returns then is
//! partial, and its caller checks the budget before it uses the result (the
//! pipeline reports an exhausted budget and fails closed).

use shield_core::budget;

/// Text read between two checks (well under a millisecond).
pub(crate) const STEP_BYTES: usize = 64 * 1024;

/// `text` in pieces of about [`STEP_BYTES`]; ends early once the budget is
/// exhausted. It is looked at between two pieces, so a short text is always
/// complete.
pub(crate) fn pieces(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() || (rest.len() < text.len() && budget::check().is_err()) {
            return None;
        }
        let mut cut = rest.len().min(STEP_BYTES);
        while !rest.is_char_boundary(cut) {
            cut += 1;
        }
        let (piece, tail) = rest.split_at(cut);
        rest = tail;
        Some(piece)
    })
}

/// Characters of `text` as [`pieces`] gives them.
pub(crate) fn chars(text: &str) -> impl Iterator<Item = char> + '_ {
    pieces(text).flat_map(str::chars)
}

/// For a pass that moves an index from 0 to `len`: the positions up to which
/// it may go on, the last one `len`. Ends early (before `len`) once the
/// budget is exhausted.
pub(crate) fn steps(len: usize) -> impl Iterator<Item = usize> {
    let mut at = 0;
    std::iter::from_fn(move || {
        if at == len || (at > 0 && budget::check().is_err()) {
            return None;
        }
        at = len.min(at + STEP_BYTES);
        Some(at)
    })
}

/// Checks the budget of a pass that moves in larger leaps. Like
/// [`pieces`], it lets a short text through.
pub(crate) struct Pace {
    next: usize,
}

impl Default for Pace {
    fn default() -> Self {
        Self { next: STEP_BYTES }
    }
}

impl Pace {
    /// True once the budget is exhausted: looked at when `at` has moved on
    /// by [`STEP_BYTES`] (bytes or characters) since the last time.
    #[inline]
    pub(crate) fn spent(&mut self, at: usize) -> bool {
        at >= self.next && {
            self.next = at + STEP_BYTES;
            budget::check().is_err()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pieces_hold_all_of_the_text() {
        for unit in ["a", "가", "a😀é"] {
            for n in [0, 1, 1000, STEP_BYTES / unit.len(), STEP_BYTES, 100_003] {
                let t = unit.repeat(n);
                assert_eq!(pieces(&t).collect::<String>(), t);
                assert!(pieces(&t).all(|p| p.len() < STEP_BYTES + 4));
            }
        }
    }

    #[test]
    fn an_exhausted_budget_ends_the_pass() {
        let t = "가".repeat(STEP_BYTES);
        let scope = budget::Scope::enter(None, 1);
        let mut it = pieces(&t);
        let mut pace = Pace::default();
        assert!(it.next().is_some());
        assert!(!pace.spent(STEP_BYTES));
        assert!(budget::charge(2).is_err());
        assert!(it.next().is_none());
        assert!(!pace.spent(STEP_BYTES + 1), "not looked at yet");
        assert!(pace.spent(2 * STEP_BYTES));
        // A short text is complete.
        assert_eq!(pieces("가나").collect::<String>(), "가나");
        let mut pace = Pace::default();
        assert!(!pace.spent(0));
        assert!(!pace.spent(STEP_BYTES - 1));
        assert!(pace.spent(STEP_BYTES));
        assert_eq!(steps(3 * STEP_BYTES).collect::<Vec<_>>(), [STEP_BYTES]);
        assert_eq!(steps(7).collect::<Vec<_>>(), [7]);
        drop(scope);
        assert_eq!(pieces(&t).count(), 3);
        let all = [STEP_BYTES, 2 * STEP_BYTES, 2 * STEP_BYTES + 1];
        assert_eq!(steps(2 * STEP_BYTES + 1).collect::<Vec<_>>(), all);
        assert_eq!(steps(0).count(), 0);
    }
}
