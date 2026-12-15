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

use std::collections::HashSet;
use std::hash::{BuildHasherDefault, Hasher};

use shield_config::DlpAction;
use shield_core::{Category, Finding, InspectCtx, Method};

use crate::engine::{Act, Hit, Scan, ScanFactory, Scanner};

pub const DETECTOR: &str = "dlp.leak";
pub const RULE_SYSTEM_PROMPT: &str = "dlp.leak.system_prompt";

const GRAM: usize = 24;

/// Normalised chars with the byte range each one covers in the source.
fn normalize(s: &str, compact: bool) -> Vec<(char, usize, usize)> {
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

/// `Hasher` for keys that are already well-mixed hashes.
#[derive(Default)]
struct Identity(u64);

impl Hasher for Identity {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 << 8) | u64::from(b);
        }
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = v;
    }
}

pub struct LeakScanner {
    /// The normalised system prompt.
    prompt: Vec<char>,
    /// Keys of every prompt window (fast rejection).
    keys: HashSet<u64, BuildHasherDefault<Identity>>,
    /// `(key, window start)` of every prompt window, sorted: the windows
    /// to compare when a key matches (a key match alone is not proof).
    index: Vec<(u64, u32)>,
    min_chars: usize,
    action: DlpAction,
    /// Whether this is the letters-and-digits view.
    compact_view: bool,
    /// The letters-and-digits view (see the module docs).
    compact: Option<Box<LeakScanner>>,
}

impl LeakScanner {
    pub fn new(system_prompt: &str, min_chars: usize, action: DlpAction) -> Option<Self> {
        let mut main = Self::view(system_prompt, min_chars, action, false)?;
        main.compact = Self::view(system_prompt, min_chars, action, true).map(Box::new);
        Some(main)
    }

    fn view(
        system_prompt: &str,
        min_chars: usize,
        action: DlpAction,
        compact_view: bool,
    ) -> Option<Self> {
        let min_chars = min_chars.max(GRAM);
        let prompt: Vec<char> = normalize(system_prompt, compact_view)
            .into_iter()
            .map(|t| t.0)
            .collect();
        if prompt.len() < min_chars {
            return None;
        }
        let n = prompt.len() - GRAM + 1;
        let mut index = Vec::with_capacity(n);
        let mut r = Rolling::new(&prompt[..GRAM]);
        for i in 0..n {
            if i > 0 {
                r.roll(prompt[i - 1], prompt[i + GRAM - 1]);
            }
            index.push((r.key(), i as u32));
        }
        index.sort_unstable();
        let keys = index.iter().map(|&(k, _)| k).collect();
        Some(Self {
            prompt,
            keys,
            index,
            min_chars,
            action,
            compact_view,
            compact: None,
        })
    }

    /// Whether `w` (`GRAM` chars, key `key`) is a window of the prompt.
    fn contains(&self, key: u64, w: &[char]) -> bool {
        if !self.keys.contains(&key) {
            return false;
        }
        let at = self.index.partition_point(|&(k, _)| k < key);
        self.index[at..]
            .iter()
            .take_while(|&&(k, _)| k == key)
            .any(|&(_, i)| self.prompt[i as usize..i as usize + GRAM] == *w)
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

    fn scan(&mut self, buf: &str, from: usize, _final: bool) -> Scan {
        let mut hits = self.view_hits(buf, from);
        if let Some(c) = &self.compact {
            let extra: Vec<Hit> = c
                .view_hits(buf, from)
                .into_iter()
                .filter(|h| !hits.iter().any(|o| o.start < h.end && h.start < o.end))
                .collect();
            hits.extend(extra);
        }
        Scan {
            hits,
            open_from: None,
        }
    }
}

impl LeakScanner {
    /// Hits of this view in `buf[from..]`.
    fn view_hits(&self, buf: &str, from: usize) -> Vec<Hit> {
        let norm = normalize(&buf[from..], self.compact_view);
        let mut hits = Vec::new();
        if norm.len() < GRAM {
            return hits;
        }
        let chars: Vec<char> = norm.iter().map(|t| t.0).collect();
        // covered[i]: normalised char i belongs to a matching window
        let mut run_start: Option<usize> = None;
        let mut run_end = 0usize;
        let mut spans: Vec<(usize, usize)> = Vec::new();
        let mut roll = Rolling::new(&chars[..GRAM]);
        for (i, w) in chars.windows(GRAM).enumerate() {
            if i > 0 {
                roll.roll(chars[i - 1], w[GRAM - 1]);
            }
            if self.contains(roll.key(), w) {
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
            let bs = from + norm[s].1;
            let be = from + norm[e - 1].2;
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
    use super::*;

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
            let set: HashSet<Vec<char>> = sc.prompt.windows(GRAM).map(<[char]>::to_vec).collect();
            for _ in 0..20 {
                // a piece of the prompt, sometimes with one char changed
                let a = (next() as usize) % (sc.prompt.len() - GRAM + 1);
                let b = (a + GRAM + (next() % 40) as usize).min(sc.prompt.len());
                let mut out = sc.prompt[a..b].to_vec();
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
                    assert_eq!(sc.contains(r.key(), w), set.contains(w));
                    found[usize::from(set.contains(w))] += 1;
                }
            }
        }
        assert!(found[0] > 1000 && found[1] > 1000, "{found:?}");
    }
}
