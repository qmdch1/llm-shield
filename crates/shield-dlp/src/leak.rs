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
//! * reversed text and ROT13 (also reversed): the letters-and-digits view
//!   of the prompt is also indexed reversed, in ROT13 and both, in the
//!   one index of that view, so a response window costs one lookup as
//!   before (see [`LeakScanner`]). The extra readings
//!   cover the first [`MAX_READING_CHARS`] letters and digits of the
//!   prompt (ROT13 only when the prompt has Latin letters);
//! * base64 / base64url / hex runs ([`crate::decoded`]: bounded, text only)
//!   and runs with percent-escapes are decoded and read like the plain
//!   response; a leak found there is reported on the whole run. An open
//!   run at the end of a stream is held until it ends (at most
//!   [`crate::decoded::HOLD_CHARS`] chars).
//!
//! A translated prompt shares no characters with the original and is not
//! found by this check.

use shield_config::DlpAction;
use shield_core::{Category, Finding, InspectCtx, Method};

use crate::engine::{Act, Hit, Scan, ScanFactory, Scanner};

pub const DETECTOR: &str = "dlp.leak";
pub const RULE_SYSTEM_PROMPT: &str = "dlp.leak.system_prompt";

const GRAM: usize = 24;

/// Letters and digits of the prompt indexed for the reversed and ROT13
/// readings (the plain views cover the whole prompt).
pub(crate) const MAX_READING_CHARS: usize = 64 * 1024;
/// Fewest percent-escapes in a run that is decoded.
const MIN_ESCAPES: usize = 4;

/// A normalised text: its chars and the byte range each one covers in the
/// source.
#[derive(Default)]
struct Norm {
    chars: Vec<char>,
    span: Vec<(usize, usize)>,
}

impl Norm {
    fn with_capacity(n: usize) -> Self {
        Self {
            chars: Vec::with_capacity(n),
            span: Vec::with_capacity(n),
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
                Some(_) => {
                    self.chars.push(' ');
                    self.span.push((i, e));
                }
                None => {}
            }
        } else if c.is_ascii() || is_hangul_syllable(c) {
            // Both lower-case to one char: themselves (Hangul syllables
            // have no case) or their ASCII lower case.
            self.chars.push(c.to_ascii_lowercase());
            self.span.push((i, e));
        } else {
            for l in c.to_lowercase() {
                self.chars.push(l);
                self.span.push((i, e));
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
/// letters-and-digits view when `compact` (see the module docs).
fn normalize_views(s: &str, first: bool, compact: bool) -> (Norm, Norm) {
    let mut a = if first {
        Norm::with_capacity(s.len())
    } else {
        Norm::default()
    };
    let mut b = if compact {
        Norm::with_capacity(s.len())
    } else {
        Norm::default()
    };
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

/// Rolling (polynomial, mod 2^64) hash of `GRAM`-char windows: the next
/// window's hash in O(1) instead of hashing 24 chars per position.
struct Rolling {
    h: u64,
    /// `BASE^(GRAM-1)`.
    top: u64,
}

const BASE: u64 = 0x100_0000_01b3;

impl Rolling {
    fn new(first: &[char]) -> Self {
        let top = (1..GRAM).fold(1u64, |a, _| a.wrapping_mul(BASE));
        let h = first.iter().fold(0u64, |a, &c| {
            a.wrapping_mul(BASE).wrapping_add(u64::from(c))
        });
        Self { h, top }
    }

    fn roll(&mut self, out: char, inc: char) {
        self.h = self
            .h
            .wrapping_sub(u64::from(out).wrapping_mul(self.top))
            .wrapping_mul(BASE)
            .wrapping_add(u64::from(inc));
    }

    /// The hash with its bits mixed (the polynomial's low bits are weak).
    fn key(&self) -> u64 {
        let mut z = self.h ^ (self.h >> 31);
        z = z.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        z ^ (z >> 29)
    }
}

/// One normalised view of the system prompt, with every `GRAM`-char
/// window indexed by its rolling-hash key.
struct View {
    /// The normalised system prompt.
    prompt: Vec<char>,
    /// Chained hash table over the window keys: `heads[key & mask]` is the
    /// first window (plus one; 0 = none) of that slot, `next[w]` the next
    /// window (plus one) of the same slot. Built in one pass, no sort; an
    /// empty slot rejects a window at once.
    heads: Vec<u32>,
    next: Vec<u32>,
    /// Key of every window.
    keys: Vec<u64>,
    mask: usize,
}

impl View {
    fn new(prompt: Vec<char>, min_chars: usize) -> Option<Self> {
        if prompt.len() < min_chars {
            return None;
        }
        let n = prompt.len() - GRAM + 1;
        let slots = (2 * n).next_power_of_two();
        let mask = slots - 1;
        let mut heads = vec![0u32; slots];
        let mut next = Vec::with_capacity(n);
        let mut keys = Vec::with_capacity(n);
        let mut r = Rolling::new(&prompt[..GRAM]);
        for i in 0..n {
            if i > 0 {
                r.roll(prompt[i - 1], prompt[i + GRAM - 1]);
            }
            let key = r.key();
            let slot = (key as usize) & mask;
            keys.push(key);
            next.push(heads[slot]);
            heads[slot] = i as u32 + 1;
        }
        Some(Self {
            prompt,
            heads,
            next,
            keys,
            mask,
        })
    }

    /// Whether `w` (`GRAM` chars, key `key`) is a window of the prompt.
    #[inline]
    fn contains(&self, key: u64, w: &[char]) -> bool {
        let mut at = self.heads[(key as usize) & self.mask];
        while at != 0 {
            let i = at as usize - 1;
            if self.keys[i] == key && self.prompt[i..i + GRAM] == *w {
                return true;
            }
            at = self.next[i];
        }
        false
    }
}

pub struct LeakScanner {
    /// The first view (lower-cased, whitespace collapsed).
    main: View,
    /// The letters-and-digits view (see the module docs) followed by its
    /// reversed, ROT13 and reversed ROT13 readings, each after a NUL (no
    /// response window holds one, so no window spans two readings): one
    /// index, one lookup per window.
    compact: Option<View>,
    min_chars: usize,
    action: DlpAction,
}

fn rot13(c: char) -> char {
    match c {
        'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
        c => c,
    }
}

impl LeakScanner {
    pub fn new(system_prompt: &str, min_chars: usize, action: DlpAction) -> Option<Self> {
        let min_chars = min_chars.max(GRAM);
        let (a, b) = normalize_views(system_prompt, true, true);
        let main = View::new(a.chars, min_chars)?;
        let head = &b.chars[..b.chars.len().min(MAX_READING_CHARS)];
        let rev: Vec<char> = head.iter().rev().copied().collect();
        let latin = head.iter().filter(|c| c.is_ascii_lowercase()).count() >= min_chars;
        let rot: Vec<char> = if latin {
            head.iter().map(|&c| rot13(c)).collect()
        } else {
            Vec::new()
        };
        let rot_rev: Vec<char> = rot.iter().rev().copied().collect();
        let compact = (b.chars.len() >= min_chars)
            .then(|| {
                let mut all = b.chars.clone();
                for r in [rev, rot, rot_rev] {
                    if !r.is_empty() {
                        all.push('\0');
                        all.extend(r);
                    }
                }
                View::new(all, min_chars)
            })
            .flatten();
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
        let (a, b) = normalize_views(text, true, self.compact.is_some());
        let mut hits = self.view_hits(&self.main, &a, from);
        if let Some(c) = &self.compact {
            let extra: Vec<Hit> = self
                .view_hits(c, &b, from)
                .into_iter()
                .filter(|h| !hits.iter().any(|o| o.start < h.end && h.start < o.end))
                .collect();
            hits.extend(extra);
        }
        hits
    }

    /// Leaks in decoded runs of `buf[from..]` (base64, hex,
    /// percent-escapes), reported on the whole run.
    fn decoded_hits(&self, buf: &str, from: usize, final_: bool, hits: &mut Vec<Hit>) {
        let found = crate::decoded::find(
            buf,
            from,
            final_,
            crate::decoded::Forms {
                encoded: true,
                spaced: false,
                reversed: false,
            },
            &[],
        );
        let mut runs: Vec<(usize, usize, String, &'static str)> = found
            .list
            .into_iter()
            .map(|d| (d.start, d.end, d.text, d.form.label()))
            .collect();
        percent_runs(buf, from, &mut runs);
        for (s, e, text, form) in runs {
            if hits.iter().any(|h| h.start < e && s < h.end) {
                continue;
            }
            let inner = self.plain_hits(&text, 0);
            if let Some(best) = inner.iter().max_by_key(|h| h.end - h.start) {
                let mut h = Hit::new(s, e, best.prio, best.act.clone(), best.finding.clone());
                h.finding.evidence = shield_core::truncate_evidence(&format!(
                    "{} ({form} form)",
                    best.finding.evidence
                ));
                hits.push(h);
            }
        }
    }
}

/// Runs of non-blank chars in `buf[from..]` with at least [`MIN_ESCAPES`]
/// percent-escapes, decoded (UTF-8, invalid sequences replaced).
fn percent_runs(buf: &str, from: usize, out: &mut Vec<(usize, usize, String, &'static str)>) {
    let b = buf.as_bytes();
    let escape = |p: usize| {
        b.get(p + 1).is_some_and(u8::is_ascii_hexdigit)
            && b.get(p + 2).is_some_and(u8::is_ascii_hexdigit)
    };
    // escapes only: most text has none, or a few `%` signs
    let escapes: Vec<usize> = buf[from..]
        .match_indices('%')
        .map(|(p, _)| from + p)
        .filter(|&p| escape(p))
        .collect();
    if escapes.len() < MIN_ESCAPES {
        return;
    }
    let mut last_end = from;
    for &p in &escapes {
        if p < last_end {
            continue;
        }
        // the run of non-blank chars around the escape
        let s = b[from..p]
            .iter()
            .rposition(u8::is_ascii_whitespace)
            .map_or(from, |k| from + k + 1);
        let e = b[p..]
            .iter()
            .position(u8::is_ascii_whitespace)
            .map_or(b.len(), |k| p + k);
        last_end = e;
        let tok = &b[s..e];
        let n = escapes.iter().filter(|&&q| q >= s && q < e).count();
        if n < MIN_ESCAPES || !buf.is_char_boundary(s) || !buf.is_char_boundary(e) {
            continue;
        }
        let mut bytes = Vec::with_capacity(tok.len());
        let mut k = 0;
        while k < tok.len() {
            if tok[k] == b'%' && escape(s + k) {
                let hex = std::str::from_utf8(&tok[k + 1..k + 3]).ok();
                if let Some(v) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    bytes.push(v);
                    k += 3;
                    continue;
                }
            }
            bytes.push(tok[k]);
            k += 1;
        }
        out.push((
            s,
            e,
            String::from_utf8_lossy(&bytes).into_owned(),
            "percent",
        ));
    }
}

impl Scanner for LeakScanner {
    fn holdback(&self) -> usize {
        // the compact view needs room for one separator per letter
        2 * (self.min_chars + GRAM)
    }

    fn context(&self) -> usize {
        0
    }

    fn scan(&mut self, buf: &str, from: usize, final_: bool) -> Scan {
        let mut hits = self.plain_hits(&buf[from..], from);
        self.decoded_hits(buf, from, final_, &mut hits);
        // an encoded run may still be written
        let open_from = if final_ {
            None
        } else {
            let pct = crate::util::trailing_run_start(buf, crate::decoded::HOLD_CHARS, |c| {
                !c.is_whitespace()
            })
            .filter(|&s| buf[s..].contains('%'));
            [crate::decoded::hold_from(buf), pct]
                .into_iter()
                .flatten()
                .min()
        };
        Scan { hits, open_from }
    }
}

impl LeakScanner {
    /// Hits of `view` in `buf[from..]` (normalised for that view: `norm`).
    fn view_hits(&self, view: &View, norm: &Norm, from: usize) -> Vec<Hit> {
        let mut hits = Vec::new();
        let chars = &norm.chars;
        if chars.len() < GRAM {
            return hits;
        }
        // covered[i]: normalised char i belongs to a matching window
        let mut run_start: Option<usize> = None;
        let mut run_end = 0usize;
        let mut spans: Vec<(usize, usize)> = Vec::new();
        let mut roll = Rolling::new(&chars[..GRAM]);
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
                let mut n = Norm::default();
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
            let (a, b) = normalize_views(&s, true, true);
            assert_eq!(flat(&a), reference(&s, false), "{s:?}");
            assert_eq!(flat(&b), reference(&s, true), "{s:?}");
            let (a1, _) = normalize_views(&s, true, false);
            let (_, b1) = normalize_views(&s, false, true);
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
}
