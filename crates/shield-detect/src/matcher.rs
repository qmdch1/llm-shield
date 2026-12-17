//! Pattern searches the detection budget can stop
//! ([`shield_core::budget`], docs/05 D114).
//!
//! A search of the `regex` crate runs to its end once it is started, and how
//! long that takes depends on the engine the crate picks while it reads. The
//! searches here stay with one engine, read the text in steps and check the
//! budget between them:
//!
//! * [`PatternSet`] tells which of many patterns may match a text. It is the
//!   filter in front of the single patterns, so it may report a pattern too
//!   many, never one too few: it runs *widened* patterns ([`widen`]), whose
//!   automata need far fewer states.
//! * [`Pattern`] finds the matches of one pattern: the same ones, in the
//!   same order, as [`Regex::find_iter`].
//! * [`find_literal`] is the same for an Aho-Corasick automaton.
//!
//! Outside a budget scope every search runs to its end.

use std::collections::VecDeque;
use std::ops::Range;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use aho_corasick::AhoCorasick;
use regex::Regex;
use regex_automata::hybrid::dfa::{Cache, DFA};
use regex_automata::hybrid::LazyStateID;
use regex_automata::nfa::thompson;
use regex_automata::util::syntax;
use regex_automata::{Anchored, Input, MatchKind};
use regex_syntax::hir::{Class, ClassUnicode, ClassUnicodeRange, Hir, HirKind, Look, Repetition};
use shield_core::budget;

/// Size limit of one compiled automaton.
const NFA_SIZE_LIMIT: usize = 64 << 20;
/// Bytes a set pass reads between two budget checks. A byte that needs a new
/// state of the automaton of all patterns costs several microseconds.
const SET_STEP_BYTES: usize = 256;
/// Bytes the search for one pattern reads between two budget checks.
const FIND_STEP_BYTES: usize = 4096;
/// Text up to this size is searched by the `regex` crate in one go: some
/// ten milliseconds at most, and faster than in steps on ordinary text (it
/// looks for literals first).
const ONE_GO_BYTES: usize = 128 * 1024;
/// Bytes a literal search reads between two budget checks.
const LITERAL_STEP_BYTES: usize = 256 * 1024;

/// Patterns of a [`PatternSet`] per part automaton. Fewer patterns need
/// fewer states (the states of a part are combinations of how far each of
/// its patterns got), more patterns make fewer passes.
const PART_PATTERNS: usize = 24;
/// State cache of the automaton of all patterns and of one part: more than
/// ordinary text fills; a full cache is emptied and built again.
const WHOLE_CACHE_BYTES: usize = 16 << 20;
const PART_CACHE_BYTES: usize = 4 << 20;
const ONE_CACHE_BYTES: usize = 2 << 20;
/// What the states of the automaton of all patterns may grow by before a
/// text is read by the parts instead: [`MAX_CREDIT`] bytes, one of them
/// earned back with every [`BYTES_PER_CREDIT`] bytes of text read. What the
/// last step before that took too much is owed: texts in the words of the
/// rules, one after the other, are read by the parts and do not each build
/// states that the next one throws away. Building states costs about 10 ns
/// per byte of them, reading a text with the parts 10 to 40 ns per byte of
/// it: past this rate the parts are the cheaper way.
const MAX_CREDIT: isize = 4 << 20;
const BYTES_PER_CREDIT: isize = 2;

/// How long a search state beyond [`kept_states`] stays in its pool unused.
/// Long enough that load which comes back every few minutes finds its states
/// again: a state that starts empty makes the searches of a burst take about
/// half as long again.
const SPARE_STATE_IDLE: Duration = Duration::from_secs(600);

/// States a pool keeps however long they go unused: one per CPU, 2 to 64,
/// which is how many threads the proxy inspects requests on.
fn kept_states() -> usize {
    static KEPT: OnceLock<usize> = OnceLock::new();
    *KEPT.get_or_init(|| {
        std::thread::available_parallelism()
            .map_or(4, |n| n.get())
            .clamp(2, 64)
    })
}

/// Reusable search state, one per thread searching at the same time.
///
/// A state holds what its automata have built so far (tens of MiB once it
/// has read varied text), and every search that runs at the same time needs
/// one of its own. The states that more searches at once than
/// [`kept_states`] added are dropped again, one per search, once they went
/// unused for [`SPARE_STATE_IDLE`]: the memory follows the load instead of
/// its highest point since the start.
struct Pool<T> {
    /// The states not in use with when each came back, the last used last.
    idle: Mutex<VecDeque<(Instant, T)>>,
    keep: usize,
    spare_idle: Duration,
}

impl<T> Pool<T> {
    fn new() -> Self {
        Self::keeping(kept_states(), SPARE_STATE_IDLE)
    }

    fn keeping(keep: usize, spare_idle: Duration) -> Self {
        Self {
            idle: Mutex::new(VecDeque::new()),
            keep,
            spare_idle,
        }
    }

    fn lock(&self) -> MutexGuard<'_, VecDeque<(Instant, T)>> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `f` with a pooled state (a panic in `f` drops the state).
    fn with<R>(&self, new: impl FnOnce() -> T, f: impl FnOnce(&mut T) -> R) -> R {
        let pooled = self.lock().pop_back();
        let mut t = pooled.map_or_else(new, |(_, t)| t);
        let r = f(&mut t);
        let now = Instant::now();
        let spare = {
            let mut idle = self.lock();
            idle.push_back((now, t));
            // States are taken from the back: the front one is the one
            // unused for the longest time.
            let unused = idle.len() > self.keep
                && idle
                    .front()
                    .is_some_and(|(since, _)| now.duration_since(*since) >= self.spare_idle);
            if unused {
                idle.pop_front()
            } else {
                None
            }
        };
        // Freed after the lock is released.
        drop(spare);
        r
    }

    #[cfg(test)]
    fn idle_states(&self) -> usize {
        self.lock().len()
    }
}

/// Which patterns of a set have a match in a text, as a filter: see the
/// module notes.
pub(crate) struct PatternSet {
    patterns: Vec<String>,
    case_insensitive: bool,
    /// All patterns in one automaton: one pass over the text. `None` for a
    /// small set, which is a single part.
    whole: Option<DFA>,
    /// The patterns spread over several automata: one pass each.
    parts: OnceLock<Vec<Part>>,
    pool: Pool<SetState>,
}

struct Part {
    /// Pattern of the set per pattern of `dfa`.
    ids: Vec<usize>,
    /// `None` when it does not compile on its own: always reported.
    dfa: Option<DFA>,
}

#[derive(Default)]
struct SetState {
    whole: Option<Cache>,
    credit: isize,
    parts: Vec<Option<Cache>>,
}

impl PatternSet {
    /// The set of `patterns` (already in the form they are compiled in). The
    /// part automata are compiled on first use or by [`Self::warm_up`].
    pub(crate) fn new(patterns: Vec<String>, case_insensitive: bool) -> Result<Self, String> {
        let mut set = Self {
            patterns,
            case_insensitive,
            whole: None,
            parts: OnceLock::new(),
            pool: Pool::new(),
        };
        let all: Vec<usize> = (0..set.patterns.len()).collect();
        let dfa = set.automaton(&all, WHOLE_CACHE_BYTES)?;
        if all.len() > PART_PATTERNS {
            set.whole = Some(dfa);
        } else {
            let part = Part {
                ids: all,
                dfa: Some(dfa),
            };
            let _ = set.parts.set(vec![part]);
        }
        Ok(set)
    }

    pub(crate) fn empty() -> Self {
        Self {
            patterns: Vec::new(),
            case_insensitive: false,
            whole: None,
            parts: OnceLock::new(),
            pool: Pool::new(),
        }
    }

    /// Pattern `i` as given to [`Self::new`].
    pub(crate) fn source(&self, i: usize) -> &str {
        &self.patterns[i]
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.patterns.len()
    }

    /// Compiles the part automata now.
    pub(crate) fn warm_up(&self) {
        let _ = self.parts();
    }

    fn parts(&self) -> &[Part] {
        self.parts.get_or_init(|| {
            // Neighbours in a rule file look for the same words; spread over
            // the parts they need fewer states.
            let n = self.patterns.len().div_ceil(PART_PATTERNS);
            (0..n)
                .map(|first| {
                    let ids: Vec<usize> = (first..self.patterns.len()).step_by(n).collect();
                    let dfa = self.automaton(&ids, PART_CACHE_BYTES).ok();
                    Part { ids, dfa }
                })
                .collect()
        })
    }

    fn automaton(&self, ids: &[usize], cache_bytes: usize) -> Result<DFA, String> {
        let mut parser = regex_syntax::ParserBuilder::new()
            .case_insensitive(self.case_insensitive)
            .build();
        let mut hirs = Vec::with_capacity(ids.len());
        for &i in ids {
            let hir = parser.parse(&self.patterns[i]).map_err(|e| e.to_string())?;
            hirs.push(widen(&hir));
        }
        let nfa = thompson::Compiler::new()
            .configure(
                thompson::Config::new()
                    .which_captures(thompson::WhichCaptures::None)
                    .nfa_size_limit(Some(NFA_SIZE_LIMIT)),
            )
            .build_many_from_hir(&hirs)
            .map_err(|e| e.to_string())?;
        DFA::builder()
            .configure(
                DFA::config()
                    .match_kind(MatchKind::All)
                    .cache_capacity(cache_bytes)
                    .skip_cache_capacity_check(true),
            )
            .build_from_nfa(nfa)
            .map_err(|e| e.to_string())
    }

    /// The patterns that may match `text`, in ascending order: every one
    /// that does, and few others. Once the detection budget is exhausted the
    /// pass stops and reports what it has.
    pub(crate) fn candidates(&self, text: &str) -> Vec<usize> {
        if self.patterns.is_empty() {
            return Vec::new();
        }
        let mut found = vec![false; self.patterns.len()];
        let new = || SetState {
            credit: MAX_CREDIT,
            ..SetState::default()
        };
        self.pool
            .with(new, |state| self.scan(state, text, &mut found));
        found
            .iter()
            .enumerate()
            .filter_map(|(i, f)| f.then_some(i))
            .collect()
    }

    fn scan(&self, state: &mut SetState, text: &str, found: &mut [bool]) {
        if let Some(dfa) = self.whole.as_ref().filter(|_| state.credit > 0) {
            let cache = state.whole.get_or_insert_with(|| dfa.create_cache());
            if !whole_pass(dfa, cache, text, &mut state.credit, found) {
                return;
            }
        }
        let parts = self.parts();
        state.parts.resize_with(parts.len(), || None);
        let mut lanes: Vec<Lane<'_>> = Vec::with_capacity(LANES);
        for (part, cache) in parts.iter().zip(&mut state.parts) {
            match &part.dfa {
                Some(dfa) => lanes.push(Lane {
                    dfa,
                    ids: &part.ids,
                    cache: cache.get_or_insert_with(|| dfa.create_cache()),
                    at: LazyStateID::default(),
                }),
                None => part.ids.iter().for_each(|&i| found[i] = true),
            }
            if lanes.len() == LANES && !lanes_pass(&mut lanes, text, found) {
                return;
            }
        }
        if lanes.is_empty() || lanes_pass(&mut lanes, text, found) {
            state.credit = earned(state.credit, text.len());
        }
    }
}

fn earned(credit: isize, bytes: usize) -> isize {
    let bytes = isize::try_from(bytes).unwrap_or(isize::MAX);
    credit
        .saturating_add(bytes / BYTES_PER_CREDIT)
        .min(MAX_CREDIT)
}

/// One pass of the automaton of all patterns over `text`. True when its
/// states outgrew the credit: `found` is then incomplete, and the parts have
/// to read the text. (False when the detection budget is exhausted as well:
/// nothing is left to do.)
fn whole_pass(
    dfa: &DFA,
    cache: &mut Cache,
    text: &str,
    credit: &mut isize,
    found: &mut [bool],
) -> bool {
    let (mut used, mut emptied) = (cache.memory_usage(), cache.clear_count());
    // No step of the search can fail (no quit bytes, no limit on emptying
    // the cache); if one did, the parts would read the text instead.
    let Ok(mut id) = dfa.start_state_forward(cache, &Input::new(text)) else {
        return true;
    };
    for step in text.as_bytes().chunks(SET_STEP_BYTES) {
        if budget::check().is_err() {
            return false;
        }
        for &b in step {
            let Ok(next) = dfa.next_state(cache, id, b) else {
                return true;
            };
            id = next;
            if id.is_tagged() && id.is_match() {
                for i in 0..dfa.match_len(cache, id) {
                    found[dfa.match_pattern(cache, id, i).as_usize()] = true;
                }
            }
        }
        let now = (cache.memory_usage(), cache.clear_count());
        let grown = if now.1 == emptied {
            now.0.saturating_sub(used)
        } else {
            // It was full in between.
            WHOLE_CACHE_BYTES.saturating_sub(used) + now.0
        };
        (used, emptied) = now;
        let grown = isize::try_from(grown).unwrap_or(isize::MAX);
        *credit = earned(credit.saturating_sub(grown), step.len());
        if *credit <= 0 {
            return true;
        }
    }
    let Ok(id) = dfa.next_eoi_state(cache, id) else {
        return true;
    };
    if id.is_match() {
        for i in 0..dfa.match_len(cache, id) {
            found[dfa.match_pattern(cache, id, i).as_usize()] = true;
        }
    }
    false
}

/// Parts that read the text together: while the processor waits for the
/// next state of one it looks up that of the others.
const LANES: usize = 4;

struct Lane<'a> {
    dfa: &'a DFA,
    ids: &'a [usize],
    cache: &'a mut Cache,
    at: LazyStateID,
}

impl Lane<'_> {
    fn report(&self, found: &mut [bool]) {
        for i in 0..self.dfa.match_len(self.cache, self.at) {
            found[self.ids[self.dfa.match_pattern(self.cache, self.at, i).as_usize()]] = true;
        }
    }
}

/// One pass of `lanes` over `text`, which takes them out. False when the
/// detection budget stopped it.
fn lanes_pass(lanes: &mut Vec<Lane<'_>>, text: &str, found: &mut [bool]) -> bool {
    let done = try_lanes_pass(lanes, text, found).unwrap_or_else(|| {
        // Cannot happen (see `whole_pass`); these patterns were not looked
        // for in all of the text: report them.
        for l in lanes.iter() {
            l.ids.iter().for_each(|&i| found[i] = true);
        }
        true
    });
    lanes.clear();
    done
}

/// [`lanes_pass`]; `None` when a step of the search failed.
fn try_lanes_pass(lanes: &mut [Lane<'_>], text: &str, found: &mut [bool]) -> Option<bool> {
    for l in lanes.iter_mut() {
        l.at = l.dfa.start_state_forward(l.cache, &Input::new(text)).ok()?;
    }
    for step in text.as_bytes().chunks(SET_STEP_BYTES) {
        if budget::check().is_err() {
            return Some(false);
        }
        for &b in step {
            for l in lanes.iter_mut() {
                l.at = l.dfa.next_state(l.cache, l.at, b).ok()?;
                if l.at.is_tagged() && l.at.is_match() {
                    l.report(found);
                }
            }
        }
    }
    for l in lanes.iter_mut() {
        l.at = l.dfa.next_eoi_state(l.cache, l.at).ok()?;
        if l.at.is_match() {
            l.report(found);
        }
    }
    Some(true)
}

/// Ranges of a Unicode class past which [`widen`] replaces it.
const WIDE_CLASS_RANGES: usize = 32;

/// A pattern that matches wherever `hir` does, and needs a much smaller
/// automaton:
///
/// * a counted repetition (`[^.\n]{0,40}`) becomes an uncounted one: the
///   automaton has to remember that a gap is open, not how long it is (each
///   length is another state, and the patterns multiply);
/// * a class of many ranges (`\w`, `\p{L}`) takes every character past
///   ASCII;
/// * a Unicode word boundary, which the lazy DFA does not have, matches
///   everywhere.
///
/// A regex has no operator that turns a wider part into a narrower whole, so
/// widening the parts widens the pattern.
fn widen(hir: &Hir) -> Hir {
    match hir.kind() {
        HirKind::Empty | HirKind::Literal(_) => hir.clone(),
        HirKind::Class(Class::Unicode(c)) if c.ranges().len() > WIDE_CLASS_RANGES => {
            let ascii = c
                .ranges()
                .iter()
                .filter(|r| r.start().is_ascii())
                .map(|r| ClassUnicodeRange::new(r.start(), r.end().min('\u{7F}')));
            let rest = ClassUnicodeRange::new('\u{80}', char::MAX);
            Hir::class(Class::Unicode(ClassUnicode::new(
                ascii.chain(std::iter::once(rest)),
            )))
        }
        HirKind::Class(_) => hir.clone(),
        HirKind::Look(look) => match look {
            Look::WordUnicode
            | Look::WordUnicodeNegate
            | Look::WordStartUnicode
            | Look::WordEndUnicode
            | Look::WordStartHalfUnicode
            | Look::WordEndHalfUnicode => Hir::empty(),
            _ => hir.clone(),
        },
        HirKind::Repetition(r) => {
            let sub = Box::new(widen(&r.sub));
            let counted = r.min > 1 || r.max.is_some_and(|m| m > 1);
            Hir::repetition(Repetition {
                min: if counted { r.min.min(1) } else { r.min },
                max: if counted { None } else { r.max },
                greedy: r.greedy,
                sub,
            })
        }
        HirKind::Capture(c) => widen(&c.sub),
        HirKind::Concat(v) => Hir::concat(v.iter().map(widen).collect()),
        HirKind::Alternation(v) => Hir::alternation(v.iter().map(widen).collect()),
    }
}

/// One pattern whose search of a long text checks the detection budget.
pub(crate) struct Pattern {
    re: Regex,
    case_insensitive: bool,
    /// Compiled when the first long text is searched. `None` when the
    /// pattern has no stepwise form (it matches the empty string or has a
    /// Unicode word boundary; no built-in pattern does either): `re` then
    /// searches long texts in one go as well.
    steps: OnceLock<Option<Box<Steps>>>,
}

/// The two automata of a search in steps: the first finds where the
/// leftmost match ends, the second reads back to where it starts.
struct Steps {
    fwd: DFA,
    rev: DFA,
    pool: Pool<(Cache, Cache)>,
}

impl Pattern {
    /// `re`, compiled with `case_insensitive` as given and otherwise the
    /// default options.
    pub(crate) fn new(re: Regex, case_insensitive: bool) -> Self {
        Self {
            re,
            case_insensitive,
            steps: OnceLock::new(),
        }
    }

    pub(crate) fn regex(&self) -> &Regex {
        &self.re
    }

    fn steps(&self) -> Option<&Steps> {
        self.steps
            .get_or_init(|| Steps::new(self.re.as_str(), self.case_insensitive).map(Box::new))
            .as_deref()
    }

    #[cfg(test)]
    pub(crate) fn is_stepwise(&self) -> bool {
        self.steps().is_some()
    }

    #[cfg(test)]
    pub(crate) fn find_in_steps(&self, text: &str) -> Vec<Range<usize>> {
        self.matches(text, true).collect()
    }

    /// The matches of the pattern in `text`, as [`Regex::find_iter`] gives
    /// them; ends early once the detection budget is exhausted.
    pub(crate) fn find_iter<'a>(
        &'a self,
        text: &'a str,
    ) -> impl Iterator<Item = Range<usize>> + 'a {
        self.matches(text, text.len() > ONE_GO_BYTES)
    }

    /// [`Self::find_iter`], in steps or in one go.
    fn matches<'a>(
        &'a self,
        text: &'a str,
        in_steps: bool,
    ) -> impl Iterator<Item = Range<usize>> + 'a {
        let steps = if in_steps { self.steps() } else { None };
        let mut one_go = steps.is_none().then(|| self.re.find_iter(text));
        let mut at = 0;
        std::iter::from_fn(move || match (&mut one_go, steps) {
            (Some(it), _) => it.next().map(|m| m.range()),
            (None, Some(s)) => {
                let m = s.find_at(text, at)?;
                at = m.end;
                Some(m)
            }
            (None, None) => None,
        })
    }
}

impl Steps {
    fn new(pattern: &str, case_insensitive: bool) -> Option<Self> {
        let hir = regex_syntax::ParserBuilder::new()
            .case_insensitive(case_insensitive)
            .build()
            .parse(pattern)
            .ok()?;
        if hir.properties().minimum_len().is_none_or(|n| n == 0) {
            return None;
        }
        let build = |reverse: bool| {
            DFA::builder()
                .syntax(syntax::Config::new().case_insensitive(case_insensitive))
                .thompson(
                    thompson::Config::new()
                        .reverse(reverse)
                        .which_captures(thompson::WhichCaptures::None)
                        .nfa_size_limit(Some(NFA_SIZE_LIMIT)),
                )
                .configure(
                    DFA::config()
                        .match_kind(if reverse {
                            MatchKind::All
                        } else {
                            MatchKind::LeftmostFirst
                        })
                        .cache_capacity(ONE_CACHE_BYTES)
                        .skip_cache_capacity_check(true),
                )
                .build(pattern)
                .ok()
        };
        Some(Self {
            fwd: build(false)?,
            rev: build(true)?,
            pool: Pool::new(),
        })
    }

    /// The leftmost match that starts at `at` or later; `None` also once the
    /// detection budget is exhausted.
    fn find_at(&self, text: &str, at: usize) -> Option<Range<usize>> {
        self.pool.with(
            || (self.fwd.create_cache(), self.rev.create_cache()),
            |(fwd, rev)| {
                let end = self.end_of_match(fwd, text, at)?;
                let start = self.start_of_match(rev, text, at, end)?;
                Some(start..end)
            },
        )
    }

    /// A state that matches says so one byte late: the match ended before
    /// the byte that led to it.
    fn end_of_match(&self, cache: &mut Cache, text: &str, at: usize) -> Option<usize> {
        let dfa = &self.fwd;
        let input = Input::new(text).range(at..);
        let mut id = dfa.start_state_forward(cache, &input).ok()?;
        let mut end = None;
        let mut pos = at;
        for step in text.as_bytes()[at..].chunks(FIND_STEP_BYTES) {
            budget::check().ok()?;
            for &b in step {
                id = dfa.next_state(cache, id, b).ok()?;
                if id.is_tagged() {
                    if id.is_match() {
                        end = Some(pos);
                    } else if id.is_dead() {
                        return end;
                    }
                }
                pos += 1;
            }
        }
        if dfa.next_eoi_state(cache, id).ok()?.is_match() {
            end = Some(pos);
        }
        end
    }

    fn start_of_match(
        &self,
        cache: &mut Cache,
        text: &str,
        at: usize,
        end: usize,
    ) -> Option<usize> {
        let dfa = &self.rev;
        let input = Input::new(text).range(at..end).anchored(Anchored::Yes);
        let mut id = dfa.start_state_reverse(cache, &input).ok()?;
        let mut start = None;
        let mut pos = end;
        for step in text.as_bytes()[at..end].rchunks(FIND_STEP_BYTES) {
            budget::check().ok()?;
            for &b in step.iter().rev() {
                id = dfa.next_state(cache, id, b).ok()?;
                if id.is_tagged() {
                    if id.is_match() {
                        start = Some(pos);
                    } else if id.is_dead() {
                        return start;
                    }
                }
                pos -= 1;
            }
        }
        // What stands before the searched part still decides about a
        // boundary at its start.
        let id = match at.checked_sub(1) {
            Some(before) => dfa.next_state(cache, id, text.as_bytes()[before]),
            None => dfa.next_eoi_state(cache, id),
        };
        if id.ok()?.is_match() {
            start = Some(pos);
        }
        start
    }
}

/// The first match of `ac` (of the standard match kind) in `text` that
/// starts at `at` or later: the one that ends first. `None` also once the
/// detection budget is exhausted.
pub(crate) fn find_literal(
    ac: &AhoCorasick,
    text: &str,
    mut at: usize,
) -> Option<aho_corasick::Match> {
    let longest = ac.max_pattern_len();
    loop {
        let to = (at + LITERAL_STEP_BYTES + longest).min(text.len());
        let input = aho_corasick::Input::new(text).range(at..to);
        if let Some(m) = ac.find(input) {
            return Some(m);
        }
        if to == text.len() || budget::check().is_err() {
            return None;
        }
        // No match ends before `to`, so none starts this far from it.
        at = to + 1 - longest.max(1);
    }
}

/// The groups of a match longer than this are looked for in a [`Shortened`]
/// text: that search of the `regex` crate cannot be stopped.
const LONG_MATCH_BYTES: usize = 4096;
/// Characters kept at both ends of a run of blanks and commas: more than any
/// pattern counts.
const KEPT_OF_RUN: usize = 256;

/// A long match without most of its blanks. The words of a pattern are short
/// and few; what makes a match long is the runs of blanks (and commas)
/// between them, which a pattern reads with a loop over a class. In the
/// middle of a long run only the first of every different character is kept:
/// a loop gets past those exactly when it gets past the run.
pub(crate) struct Shortened {
    /// The character before the match, the shortened match, the character
    /// after it and one that is in no pattern (the text goes on there).
    pub(crate) text: String,
    pub(crate) span: Range<usize>,
    /// `(position in text, bytes left out before it)`.
    left_out: Vec<(usize, usize)>,
}

impl Shortened {
    /// `None` when the match is short enough as it is.
    pub(crate) fn new(text: &str, span: &Range<usize>) -> Option<Self> {
        if span.len() <= LONG_MATCH_BYTES {
            return None;
        }
        let mut s = Self {
            text: text[..span.start].chars().next_back().into_iter().collect(),
            span: 0..0,
            left_out: Vec::new(),
        };
        s.span.start = s.text.len();
        let mut skipped = span.start - s.text.len();
        s.left_out.push((0, skipped));
        let is_gap = |c: char| c == ',' || c.is_whitespace();
        let mut rest = &text[span.clone()];
        while !rest.is_empty() {
            let word = rest.find(is_gap).unwrap_or(rest.len());
            s.text.push_str(&rest[..word]);
            rest = &rest[word..];
            let run = rest.find(|c| !is_gap(c)).unwrap_or(rest.len());
            let (gap, after) = rest.split_at(run);
            rest = after;
            let head = gap
                .char_indices()
                .nth(KEPT_OF_RUN)
                .map_or(gap.len(), |(i, _)| i);
            let tail = gap
                .char_indices()
                .rev()
                .nth(KEPT_OF_RUN)
                .map_or(0, |(i, _)| i)
                .max(head);
            s.text.push_str(&gap[..head]);
            let mut kept = Vec::new();
            for c in gap[head..tail].chars() {
                if !kept.contains(&c) {
                    kept.push(c);
                }
            }
            let kept: String = kept.into_iter().collect();
            s.text.push_str(&kept);
            if kept.len() < tail - head {
                skipped += tail - head - kept.len();
                s.left_out.push((s.text.len(), skipped));
            }
            s.text.push_str(&gap[tail..]);
        }
        s.span.end = s.text.len();
        if let Some(c) = text[span.end..].chars().next() {
            s.text.extend([c, '\0']);
        }
        Some(s)
    }

    /// Position in the original text of `at`, which is not in a run.
    pub(crate) fn original(&self, at: usize) -> usize {
        let n = self.left_out.partition_point(|l| l.0 <= at);
        at + self.left_out[n - 1].1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORDS: &[&str] = &["alpha", "beta", "gamma", "delta"];

    /// Patterns whose union needs a state for every way their gaps can be
    /// open, as a rule set does.
    fn patterns(n: usize) -> Vec<String> {
        (0..n)
            .map(|i| {
                let w = |k: usize| WORDS[(i / WORDS.len().pow(k as u32)) % WORDS.len()];
                format!(r"{}[^.\n]{{0,{}}}{}\W{}", w(0), 20 + i, w(1), w(2))
            })
            .collect()
    }

    fn set(pats: &[String]) -> PatternSet {
        PatternSet::new(pats.to_vec(), true).unwrap()
    }

    /// `n` searches of `pool` at the same time, each with a state of its
    /// own.
    fn at_once(pool: &Pool<Vec<u8>>, n: usize) {
        pool.with(Vec::new, |_| {
            if n > 1 {
                at_once(pool, n - 1);
            }
        });
    }

    #[test]
    fn a_pool_keeps_the_spare_states_only_while_they_are_used() {
        // The last used state is the next one taken.
        let pool: Pool<Vec<u8>> = Pool::keeping(2, Duration::from_secs(3600));
        pool.with(Vec::new, |state| state.push(1));
        pool.with(Vec::new, |state| assert_eq!(state.as_slice(), [1]));
        // Used a moment ago: all five stay.
        at_once(&pool, 5);
        assert_eq!(pool.idle_states(), 5);
        // Unused for long enough: all but the two that are always kept go.
        let pool: Pool<Vec<u8>> = Pool::keeping(2, Duration::ZERO);
        at_once(&pool, 5);
        assert_eq!(pool.idle_states(), 2);
        for _ in 0..3 {
            at_once(&pool, 1);
            assert_eq!(pool.idle_states(), 2);
        }
        // One spare state goes per search, the one unused for longest.
        let pool: Pool<Vec<u8>> = Pool::keeping(1, Duration::ZERO);
        for id in 1..=3u8 {
            pool.lock().push_back((Instant::now(), vec![id]));
        }
        pool.with(Vec::new, |state| assert_eq!(state.as_slice(), [3]));
        assert_eq!(pool.idle_states(), 2);
        pool.with(Vec::new, |state| assert_eq!(state.as_slice(), [3]));
        assert_eq!(pool.idle_states(), 1);
        pool.with(Vec::new, |state| assert_eq!(state.as_slice(), [3]));
        assert_eq!(pool.idle_states(), 1);
    }

    #[test]
    fn candidates_hold_every_matching_pattern() {
        for n in [0, 1, PART_PATTERNS, 3 * PART_PATTERNS + 1] {
            let pats = patterns(n);
            let (s, res) = (
                set(&pats),
                pats.iter()
                    .map(|p| Regex::new(&format!("(?i){p}")).unwrap())
                    .collect::<Vec<_>>(),
            );
            for text in [
                String::new(),
                "nothing".into(),
                "Alpha beta gamma".into(),
                "beta x alpha beta, alpha alpha. delta gamma\ndelta delta delta".into(),
            ] {
                let found = s.candidates(&text);
                assert!(found.is_sorted());
                for (i, re) in res.iter().enumerate() {
                    assert!(!re.is_match(&text) || found.contains(&i), "{re} {text:?}");
                }
            }
        }
    }

    /// A match at the very end of a text is found, unless the budget ends
    /// before: then the text is not read to its end, by neither way of
    /// reading it.
    #[test]
    fn an_exhausted_budget_stops_the_pass() {
        let pats = patterns(PART_PATTERNS * 2);
        let s = set(&pats);
        let end = "alpha alpha alpha";
        let text = "x".repeat(64 * SET_STEP_BYTES) + end;
        let p = Pattern::new(Regex::new("alpha$").unwrap(), false);
        let ac = AhoCorasick::new(["alpha"]).unwrap();
        let literals = "x".repeat(2 * LITERAL_STEP_BYTES) + end;
        assert!(s.candidates(&text).contains(&0));
        assert_eq!(p.find_in_steps(&text)[0], text.len() - 5..text.len());
        assert!(find_literal(&ac, &literals, 0).is_some());

        let _scope = budget::Scope::enter(None, 0);
        assert!(budget::charge(1).is_err());
        assert!(s.candidates(&text).is_empty());
        assert!(p.find_in_steps(&text).is_empty());
        assert!(find_literal(&ac, &literals, 0).is_none());
        let mut found = vec![false; pats.len()];
        let parts = s.parts();
        let mut caches: Vec<Cache> = parts
            .iter()
            .map(|p| p.dfa.as_ref().unwrap().create_cache())
            .collect();
        let mut lanes: Vec<Lane<'_>> = parts
            .iter()
            .zip(&mut caches)
            .map(|(p, cache)| Lane {
                dfa: p.dfa.as_ref().unwrap(),
                ids: &p.ids,
                cache,
                at: LazyStateID::default(),
            })
            .collect();
        assert!(!lanes_pass(&mut lanes, &text, &mut found));
        assert!(!found.contains(&true));
    }

    /// A text whose states outgrow the credit is read by the parts: the
    /// states built for it stay within what the text pays for.
    #[test]
    fn a_text_of_many_states_is_left_to_the_parts() {
        let pats = patterns(64);
        let s = set(&pats);
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut text = String::new();
        while text.len() < 512 * 1024 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            text.push_str(WORDS[(x % 4) as usize]);
            text.push_str(["", " ", "x ", "y z "][(x >> 32) as usize % 4]);
        }
        let mut state = SetState {
            credit: MAX_CREDIT,
            ..SetState::default()
        };
        let mut found = vec![false; pats.len()];
        let dfa = s.whole.as_ref().unwrap();
        let mut cache = dfa.create_cache();
        let mut credit = 64 * 1024;
        assert!(whole_pass(dfa, &mut cache, &text, &mut credit, &mut found));
        assert!(
            cache.memory_usage() < 2 << 20,
            "{} bytes of states",
            cache.memory_usage()
        );
        s.scan(&mut state, &text, &mut found);
        assert!(found.iter().all(|f| *f));

        // What was taken too much is owed: the next texts build no states
        // of the automaton of all patterns until it is paid for.
        let built = |state: &SetState| {
            let cache = state.whole.as_ref().unwrap();
            (cache.memory_usage(), cache.clear_count())
        };
        let (before, owed) = (built(&state), -64 * 1024);
        state.credit = owed;
        let mut read = 0;
        while state.credit <= 0 {
            assert!(read <= owed.unsigned_abs() * 2 && built(&state) == before);
            let part = &text[read..read + 4096];
            found.fill(false);
            s.scan(&mut state, part, &mut found);
            let all: Vec<bool> = pats
                .iter()
                .map(|p| Regex::new(p).unwrap().is_match(part))
                .collect();
            assert!(all.iter().zip(&found).all(|(m, f)| !m || *f));
            read += part.len();
        }
        assert!(read >= owed.unsigned_abs() * 2, "{read}");
    }

    #[test]
    fn a_shortened_match_keeps_its_positions() {
        let gap = " ,\t".repeat(3000);
        let text = format!("pre (one{gap}two{gap}\u{3000}three) post");
        let span = text.find("one").unwrap()..text.find(')').unwrap();
        assert!(Shortened::new(&text, &(0..LONG_MATCH_BYTES)).is_none());
        let s = Shortened::new(&text, &span).unwrap();
        assert!(s.text.len() < 2500, "{}", s.text.len());
        assert!(s.text.starts_with('(') && s.text.ends_with(")\0"));
        assert_eq!(s.original(s.span.start), span.start);
        assert_eq!(s.original(s.span.end), span.end);
        for w in ["one", "two", "three"] {
            let at = s.text.find(w).unwrap();
            assert_eq!(s.original(at), text.find(w).unwrap(), "{w}");
            assert_eq!(s.original(at + w.len()), text.find(w).unwrap() + w.len());
        }
    }
}
