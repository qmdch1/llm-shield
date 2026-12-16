//! System prompt leakage: long verbatim overlaps between the model output and
//! the request's system prompt (docs/05 system prompt extraction, response side).
//!
//! Both sides are normalised (lower-cased, whitespace collapsed, invisible and
//! punctuation-only differences kept as is). Every `gram` chars window of the
//! system prompt is indexed; output windows that match are merged into spans
//! and spans of at least `min_chars` chars are reported.
//!
//! A second, compact view keeps only letters and digits (lower-cased), so
//! the prompt is found when the output writes it with other spacing or
//! joiners between words or letters (`never_reveal_salary`, `N e v e r`,
//! one word per line). Its spans are reported where the first view found
//! none; they need `min_chars` letters and digits.
//!
//! Other readings of the response, as for canary tokens:
//!
//! * reversed text and ROT13 (also reversed): a window of the
//!   letters-and-digits view is indexed under one key that it shares with
//!   its three other readings ([`Readings`]), so the index covers the whole
//!   prompt in every reading at the size of one view, and a response window
//!   still costs one lookup (ROT13 only when the prompt has Latin
//!   letters);
//! * base64 / base64url / base32 / hex / Ascii85 runs and runs with
//!   percent-escapes, up to three layers of them ([`crate::decoded`]:
//!   bounded, text only), are decoded and read like the plain response; a
//!   leak found there is reported on the run (in a run longer than
//!   [`crate::decoded::HOLD_CHARS`] on the part that encodes it). An open
//!   run at the end of a stream is held until it ends, of a longer one the
//!   last [`crate::decoded::HOLD_CHARS`] chars.
//!
//! A translated prompt shares no characters with the original and is not
//! found by this check.

use shield_config::DlpAction;
use shield_core::{Category, Finding, InspectCtx, Method};

use crate::decoded::Spread;
use crate::engine::{Act, Hit, Scan, ScanFactory, Scanner};
use crate::util::Taken;

pub const DETECTOR: &str = "dlp.leak";
pub const RULE_SYSTEM_PROMPT: &str = "dlp.leak.system_prompt";

const GRAM: usize = 24;

/// A normalised text: its chars and the byte range each one covers in the
/// source.
#[derive(Default)]
struct Norm {
    chars: Vec<char>,
    /// Empty when the text is only indexed (`spans: false`).
    span: Vec<(usize, usize)>,
    spans: bool,
}

impl Norm {
    fn with_capacity(n: usize, spans: bool) -> Self {
        Self {
            chars: Vec::with_capacity(n),
            span: Vec::with_capacity(if spans { n } else { 0 }),
            spans,
        }
    }

    #[inline]
    fn add(&mut self, c: char, i: usize, e: usize) {
        self.chars.push(c);
        if self.spans {
            self.span.push((i, e));
        }
    }

    /// Appends source char `c` at bytes `i..e`: whitespace collapses into
    /// one blank (none at the start), everything else is lower-cased.
    #[inline]
    fn push(&mut self, c: char, ws: bool, i: usize, e: usize) {
        if ws {
            match self.chars.last() {
                Some(' ') => {
                    if let Some(last) = self.span.last_mut() {
                        last.1 = e;
                    }
                }
                Some(_) => self.add(' ', i, e),
                None => {}
            }
        } else if c.is_ascii() || is_hangul_syllable(c) {
            // Both lower-case to one char: themselves (Hangul syllables
            // have no case) or their ASCII lower case.
            self.add(c.to_ascii_lowercase(), i, e);
        } else {
            for l in c.to_lowercase() {
                self.add(l, i, e);
            }
        }
    }
}

#[inline]
fn is_hangul_syllable(c: char) -> bool {
    matches!(c, '\u{AC00}'..='\u{D7A3}')
}

/// `(c.is_whitespace(), c.is_alphanumeric())`, without the Unicode table
/// lookups for Hangul syllables (letters, not blanks).
#[inline]
fn classify(c: char) -> (bool, bool) {
    if is_hangul_syllable(c) {
        (false, true)
    } else {
        (c.is_whitespace(), c.is_alphanumeric())
    }
}

/// The normalised views of `s` in one pass: the first view, and the
/// letters-and-digits view when `compact` (see the module docs), with the
/// source ranges when `spans`.
fn normalize_views(s: &str, first: bool, compact: bool, spans: bool) -> (Norm, Norm) {
    let view = |wanted: bool| {
        if wanted {
            Norm::with_capacity(s.len(), spans)
        } else {
            Norm::default()
        }
    };
    let (mut a, mut b) = (view(first), view(compact));
    for (i, c) in s.char_indices() {
        let e = i + c.len_utf8();
        let (ws, alnum) = classify(c);
        if first {
            a.push(c, ws, i, e);
        }
        if compact && alnum {
            b.push(c, ws, i, e);
        }
    }
    (a, b)
}

/// Key of a `GRAM`-char window, computed for the next window in O(1)
/// instead of reading 24 chars per position.
trait WindowKey {
    fn new(first: &[char]) -> Self;
    fn roll(&mut self, out: char, inc: char);
    fn key(&self) -> u64;
    /// `w` is the prompt window `p` in a reading of this key.
    fn same(p: &[char], w: &[char]) -> bool;
}

const BASE: u64 = 0x100_0000_01b3;
/// `BASE^(GRAM-1)`.
const TOP: u64 = {
    let mut t = 1u64;
    let mut i = 1;
    while i < GRAM {
        t = t.wrapping_mul(BASE);
        i += 1;
    }
    t
};
/// The inverse of `BASE` modulo 2^64 (Newton's iteration; `BASE` is odd).
const INVERSE: u64 = {
    let mut x = BASE;
    let mut i = 0;
    while i < 6 {
        x = x.wrapping_mul(2u64.wrapping_sub(BASE.wrapping_mul(x)));
        i += 1;
    }
    x
};

/// A hash with its bits mixed (the polynomial's low bits are weak).
#[inline]
fn mix(h: u64) -> u64 {
    let mut z = h ^ (h >> 31);
    z = z.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    z ^ (z >> 29)
}

/// Rolling (polynomial, mod 2^64) hash of the window as written.
struct Rolling {
    h: u64,
}

impl WindowKey for Rolling {
    fn new(first: &[char]) -> Self {
        let h = first.iter().fold(0u64, |a, &c| {
            a.wrapping_mul(BASE).wrapping_add(u64::from(c))
        });
        Self { h }
    }

    #[inline]
    fn roll(&mut self, out: char, inc: char) {
        self.h = self
            .h
            .wrapping_sub(u64::from(out).wrapping_mul(TOP))
            .wrapping_mul(BASE)
            .wrapping_add(u64::from(inc));
    }

    #[inline]
    fn key(&self) -> u64 {
        mix(self.h)
    }

    fn same(p: &[char], w: &[char]) -> bool {
        p == w
    }
}

/// The rolling hashes of a window and of the window reversed: the sum of
/// the mixed hashes is the same for both.
struct BothWays {
    ahead: Rolling,
    back: u64,
}

impl WindowKey for BothWays {
    fn new(first: &[char]) -> Self {
        let back = first.iter().rev().fold(0u64, |a, &c| {
            a.wrapping_mul(BASE).wrapping_add(u64::from(c))
        });
        Self {
            ahead: Rolling::new(first),
            back,
        }
    }

    #[inline]
    fn roll(&mut self, out: char, inc: char) {
        self.ahead.roll(out, inc);
        self.back = self
            .back
            .wrapping_sub(u64::from(out))
            .wrapping_mul(INVERSE)
            .wrapping_add(u64::from(inc).wrapping_mul(TOP));
    }

    #[inline]
    fn key(&self) -> u64 {
        self.ahead.key().wrapping_add(mix(self.back))
    }

    fn same(p: &[char], w: &[char]) -> bool {
        p == w || p.iter().eq(w.iter().rev())
    }
}

/// [`BothWays`] of a window and of its ROT13 form: a key that the window
/// shares with its reversed, ROT13 and reversed ROT13 readings, and with no
/// other window but by a hash collision (each reading is hashed in full).
struct Readings {
    plain: BothWays,
    rot: BothWays,
}

impl WindowKey for Readings {
    fn new(first: &[char]) -> Self {
        let rot: Vec<char> = first.iter().map(|&c| rot13(c)).collect();
        Self {
            plain: BothWays::new(first),
            rot: BothWays::new(&rot),
        }
    }

    #[inline]
    fn roll(&mut self, out: char, inc: char) {
        self.plain.roll(out, inc);
        self.rot.roll(rot13(out), rot13(inc));
    }

    #[inline]
    fn key(&self) -> u64 {
        self.plain.key().wrapping_add(self.rot.key())
    }

    fn same(p: &[char], w: &[char]) -> bool {
        BothWays::same(p, w)
            || p.iter().copied().eq(w.iter().map(|&c| rot13(c)))
            || p.iter().copied().eq(w.iter().rev().map(|&c| rot13(c)))
    }
}

/// One normalised view of the system prompt, with every `GRAM`-char
/// window indexed by its key. Memory per char of the view: 4 bytes of text
/// and 16 to 24 of index.
struct View<K> {
    /// The normalised system prompt.
    prompt: Vec<char>,
    /// Chained hash table over the window keys: `heads[key & mask]` is the
    /// first window (plus one; 0 = none) of that slot, `next[w]` the next
    /// window (plus one) of the same slot. Built in one pass, no sort; an
    /// empty slot rejects a window at once.
    heads: Vec<u32>,
    next: Vec<u32>,
    /// The high half of the key of every window (the low bits choose the
    /// slot).
    tags: Vec<u32>,
    mask: usize,
    key: std::marker::PhantomData<fn() -> K>,
}

impl<K: WindowKey> View<K> {
    fn new(prompt: Vec<char>, min_chars: usize) -> Option<Self> {
        if prompt.len() < min_chars {
            return None;
        }
        let n = prompt.len() - GRAM + 1;
        let slots = (2 * n).next_power_of_two();
        let mask = slots - 1;
        let mut heads = vec![0u32; slots];
        let mut next = Vec::with_capacity(n);
        let mut tags = Vec::with_capacity(n);
        let mut r = K::new(&prompt[..GRAM]);
        for i in 0..n {
            if i > 0 {
                r.roll(prompt[i - 1], prompt[i + GRAM - 1]);
            }
            let key = r.key();
            let slot = (key as usize) & mask;
            tags.push((key >> 32) as u32);
            next.push(heads[slot]);
            heads[slot] = i as u32 + 1;
        }
        Some(Self {
            prompt,
            heads,
            next,
            tags,
            mask,
            key: std::marker::PhantomData,
        })
    }

    /// Whether `w` (`GRAM` chars, key `key`) is a window of the prompt, in
    /// a reading of `K`.
    #[inline]
    fn contains(&self, key: u64, w: &[char]) -> bool {
        let mut at = self.heads[(key as usize) & self.mask];
        while at != 0 {
            let i = at as usize - 1;
            if self.tags[i] == (key >> 32) as u32 && K::same(&self.prompt[i..i + GRAM], w) {
                return true;
            }
            at = self.next[i];
        }
        false
    }
}

/// The letters-and-digits view of the prompt (see the module docs).
enum Compact {
    /// No view: the prompt is too short for one.
    None,
    /// Written forwards and backwards.
    BothWays(View<BothWays>),
    /// Also in ROT13 (the prompt has Latin letters).
    Readings(View<Readings>),
}

pub struct LeakScanner {
    /// The first view (lower-cased, whitespace collapsed).
    main: View<Rolling>,
    compact: Compact,
    min_chars: usize,
    action: DlpAction,
}

#[inline]
fn rot13(c: char) -> char {
    match c {
        'a'..='m' => (c as u8 + 13) as char,
        'n'..='z' => (c as u8 - 13) as char,
        c => c,
    }
}

impl LeakScanner {
    pub fn new(system_prompt: &str, min_chars: usize, action: DlpAction) -> Option<Self> {
        let min_chars = min_chars.max(GRAM);
        let (a, b) = normalize_views(system_prompt, true, true, false);
        let main = View::new(a.chars, min_chars)?;
        let latin = b.chars.iter().filter(|c| c.is_ascii_lowercase()).count() >= min_chars;
        let compact = if latin {
            View::new(b.chars, min_chars).map_or(Compact::None, Compact::Readings)
        } else {
            View::new(b.chars, min_chars).map_or(Compact::None, Compact::BothWays)
        };
        Some(Self {
            main,
            compact,
            min_chars,
            action,
        })
    }

    /// Hits of the plain views in `text` (normalised here), relative to
    /// `from`: the first view, then the compact readings where it found
    /// none.
    fn plain_hits(&self, text: &str, from: usize) -> Vec<Hit> {
        let compact = !matches!(self.compact, Compact::None);
        let (a, b) = normalize_views(text, true, compact, true);
        let mut hits = self.view_hits(&self.main, &a, from);
        let mut extra = match &self.compact {
            Compact::None => Vec::new(),
            Compact::BothWays(v) => self.view_hits(v, &b, from),
            Compact::Readings(v) => self.view_hits(v, &b, from),
        };
        if !extra.is_empty() {
            let taken = Taken::new(hits.iter().map(|o| (o.start, o.end)));
            extra.retain(|h| !taken.overlaps(h.start, h.end));
        }
        hits.extend(extra);
        hits
    }

    /// Leaks in decoded runs of `buf[from..]` (every encoded form of
    /// [`crate::decoded`], nested ones included), reported on the run, in
    /// a long run on the chars that encode the leak.
    fn decoded_hits(&self, buf: &str, from: usize, final_: bool, depth: u8, hits: &mut Vec<Hit>) {
        if depth >= crate::decoded::MAX_DEPTH {
            return;
        }
        let found = crate::decoded::find(
            buf,
            from,
            final_,
            crate::decoded::Forms {
                encoded: true,
                spaced: false,
                reversed: false,
                depth,
            },
            &crate::decoded::Marks::default(),
        );
        if found.list.is_empty() {
            return;
        }
        let mut taken = Taken::new(hits.iter().map(|o| (o.start, o.end)));
        let mut spread = Spread::new(hits.iter().map(|o| (o.start, o.end)));
        let plain = hits.len();
        for d in found.list {
            let mut inner = self.plain_hits(&d.text, 0);
            self.decoded_hits(&d.text, 0, true, depth + 1, &mut inner);
            let run = d.on_run();
            if run {
                // one hit on the run: the longest overlap
                inner.sort_by_key(|h| std::cmp::Reverse(h.end - h.start));
                inner.truncate(1);
            }
            for mut h in inner {
                let (mut s, mut e) = d.source(h.start, h.end);
                if s < from {
                    continue;
                }
                if d.spread {
                    match spread.claim(s, e, run) {
                        Some(part) => (s, e) = part,
                        None => continue,
                    }
                    taken.add(s, e);
                } else if !taken.claim(s, e) {
                    continue;
                }
                h.reach = d.reach(e, h.reach, buf.len());
                (h.start, h.end) = (s, e);
                h.finding.evidence = shield_core::truncate_evidence(&format!(
                    "{} ({} form)",
                    h.finding.evidence,
                    d.form.label()
                ));
                hits.push(h);
            }
        }
        spread.drop_covered(hits, plain, |h| (h.start, h.end));
    }
}

impl Scanner for LeakScanner {
    fn holdback(&self) -> usize {
        // the compact view needs room for one separator per letter
        2 * (self.min_chars + GRAM)
    }

    fn context(&self) -> usize {
        // shows the decoder that a run was cut (see [`crate::decoded`])
        64
    }

    fn scan(&mut self, buf: &str, from: usize, final_: bool) -> Scan {
        let mut hits = self.plain_hits(&buf[from..], from);
        self.decoded_hits(buf, from, final_, 0, &mut hits);
        // an encoded run may still be written
        let open_from = if final_ {
            None
        } else {
            crate::decoded::hold_from(buf)
        };
        Scan { hits, open_from }
    }
}

impl LeakScanner {
    /// Hits of `view` in `buf[from..]` (normalised for that view: `norm`).
    fn view_hits<K: WindowKey>(&self, view: &View<K>, norm: &Norm, from: usize) -> Vec<Hit> {
        let mut hits = Vec::new();
        let chars = &norm.chars;
        if chars.len() < GRAM {
            return hits;
        }
        // covered[i]: normalised char i belongs to a matching window
        let mut run_start: Option<usize> = None;
        let mut run_end = 0usize;
        let mut spans: Vec<(usize, usize)> = Vec::new();
        let mut roll = K::new(&chars[..GRAM]);
        for (i, w) in chars.windows(GRAM).enumerate() {
            if i > 0 {
                roll.roll(chars[i - 1], w[GRAM - 1]);
            }
            if view.contains(roll.key(), w) {
                if run_start.is_none() {
                    run_start = Some(i);
                }
                run_end = i + GRAM;
            } else if let Some(s) = run_start.take() {
                spans.push((s, run_end));
            }
        }
        if let Some(s) = run_start {
            spans.push((s, run_end));
        }
        for (s, e) in spans {
            if e - s < self.min_chars {
                continue;
            }
            let bs = from + norm.span[s].0;
            let be = from + norm.span[e - 1].1;
            let act = match self.action {
                DlpAction::Redact => Act::Replace("[REDACTED:system_prompt]".into()),
                DlpAction::Block => Act::Block,
                DlpAction::Alert => Act::Alert,
            };
            let f = Finding::new(
                DETECTOR,
                RULE_SYSTEM_PROMPT,
                Category::SystemPromptExtraction,
                Method::Deterministic,
                0.95,
            )
            .with_evidence(format!("{} chars overlap with system prompt", e - s));
            hits.push(Hit::new(bs, be, 5, act, f));
        }
        hits
    }
}

/// Inspector for system prompt leakage. Applies only to requests that carry a
/// system prompt of at least `min_chars` normalised chars.
pub fn factory(
    min_chars: usize,
    action: DlpAction,
    holdback: usize,
) -> ScanFactory<impl Fn(&InspectCtx) -> Option<Box<dyn Scanner>> + Send + Sync> {
    ScanFactory::new("dlp.leak", holdback, move |ctx| {
        let sp = ctx.system_prompt.as_deref()?;
        LeakScanner::new(sp, min_chars, action).map(|s| Box::new(s) as Box<dyn Scanner>)
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    /// The normalisation before the one-pass views (both views built
    /// separately, every char through the Unicode tables).
    fn reference(s: &str, compact: bool) -> Vec<(char, usize, usize)> {
        let mut out: Vec<(char, usize, usize)> = Vec::new();
        for (i, c) in s.char_indices() {
            let e = i + c.len_utf8();
            if compact && !c.is_alphanumeric() {
                continue;
            }
            if c.is_whitespace() {
                match out.last_mut() {
                    Some((' ', _, end)) => *end = e,
                    Some(_) => out.push((' ', i, e)),
                    None => {}
                }
            } else {
                for l in c.to_lowercase() {
                    out.push((l, i, e));
                }
            }
        }
        out
    }

    fn flat(n: &Norm) -> Vec<(char, usize, usize)> {
        n.chars
            .iter()
            .zip(&n.span)
            .map(|(&c, &(i, e))| (c, i, e))
            .collect()
    }

    /// The fast paths classify and lower-case exactly like the Unicode
    /// tables, and the one-pass views equal the reference normalisation
    /// (random text over blanks, ASCII, Hangul, other scripts and case
    /// mappings that expand).
    #[test]
    fn views_match_reference() {
        for c in ('\0'..='\u{7F}').chain('\u{AC00}'..='\u{D7A3}') {
            assert_eq!(
                classify(c),
                (c.is_whitespace(), c.is_alphanumeric()),
                "{c:?}"
            );
            if !c.is_whitespace() {
                let mut n = Norm::with_capacity(1, true);
                n.push(c, false, 0, c.len_utf8());
                assert_eq!(n.chars, c.to_lowercase().collect::<Vec<_>>(), "{c:?}");
            }
        }
        let alphabet: Vec<char> = "aZ 0_\t\n\u{3000}\u{85}가힣ㄱ\u{1100}İẞΣ\u{300}-.,é日\u{200B}"
            .chars()
            .collect();
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        for _ in 0..2000 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let len = (seed % 64) as usize;
            let s: String = (0..len)
                .map(|k| alphabet[((seed >> (k % 50)) as usize + k * 7) % alphabet.len()])
                .collect();
            let (a, b) = normalize_views(&s, true, true, true);
            assert_eq!(flat(&a), reference(&s, false), "{s:?}");
            assert_eq!(flat(&b), reference(&s, true), "{s:?}");
            let (a1, _) = normalize_views(&s, true, false, true);
            let (_, b1) = normalize_views(&s, false, true, true);
            assert_eq!(flat(&a1), flat(&a));
            assert_eq!(flat(&b1), flat(&b));
        }
    }

    /// The rolling-hash index finds exactly the windows a set of all
    /// prompt windows finds (randomised over small alphabets, so that
    /// windows repeat and partial overlaps are common).
    #[test]
    fn index_matches_window_set() {
        let mut seed = 0x1234_5678_9abc_def1_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let alphabet: Vec<char> = "ab 가c\u{e9}".chars().collect();
        let mut found = [0usize; 2];
        for _ in 0..300 {
            let len = 24 + (next() % 200) as usize;
            let prompt: String = (0..len).map(|_| alphabet[(next() % 3) as usize]).collect();
            let Some(sc) = LeakScanner::new(&prompt, 24, DlpAction::Alert) else {
                continue;
            };
            let set: HashSet<Vec<char>> =
                sc.main.prompt.windows(GRAM).map(<[char]>::to_vec).collect();
            for _ in 0..20 {
                // a piece of the prompt, sometimes with one char changed
                let a = (next() as usize) % (sc.main.prompt.len() - GRAM + 1);
                let b = (a + GRAM + (next() % 40) as usize).min(sc.main.prompt.len());
                let mut out = sc.main.prompt[a..b].to_vec();
                if next() % 2 == 0 {
                    let i = (next() as usize) % out.len();
                    out[i] = alphabet[(next() % alphabet.len() as u64) as usize];
                }
                let mut r = Rolling::new(&out[..GRAM]);
                for (i, w) in out.windows(GRAM).enumerate() {
                    if i > 0 {
                        r.roll(out[i - 1], w[GRAM - 1]);
                    }
                    assert_eq!(Rolling::new(w).key(), r.key());
                    assert_eq!(sc.main.contains(r.key(), w), set.contains(w));
                    found[usize::from(set.contains(w))] += 1;
                }
            }
        }
        assert!(found[0] > 1000 && found[1] > 1000, "{found:?}");
    }

    /// A window shares its key with its three other readings, rolled or
    /// computed afresh, and with no other window of a random set.
    #[test]
    fn readings_share_one_key() {
        assert_eq!(BASE.wrapping_mul(INVERSE), 1);
        let mut seed = 0x0dd0_5ca1_ab1e_f00d_u64;
        let alphabet: Vec<char> = "abnozm09가나é".chars().collect();
        let text: Vec<char> = (0..20_000)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                alphabet[(seed >> 20) as usize % alphabet.len()]
            })
            .collect();
        let mut roll = Readings::new(&text[..GRAM]);
        let mut keys: HashSet<u64> = HashSet::new();
        for (i, w) in text.windows(GRAM).enumerate() {
            if i > 0 {
                roll.roll(text[i - 1], w[GRAM - 1]);
            }
            let rev: Vec<char> = w.iter().rev().copied().collect();
            let rot: Vec<char> = w.iter().map(|&c| rot13(c)).collect();
            let both: Vec<char> = rot.iter().rev().copied().collect();
            for r in [w, &rev, &rot, &both] {
                assert_eq!(Readings::new(r).key(), roll.key());
                assert!(Readings::same(w, r));
            }
            assert!(keys.insert(roll.key()), "{i}");
        }
    }
}
