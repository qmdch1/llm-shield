//! System prompt leakage: long verbatim overlaps between the model output and
//! the request's system prompt (docs/05 system prompt extraction, response side).
//!
//! Both sides are normalised (lower-cased, whitespace collapsed, invisible and
//! punctuation-only differences kept as is). Every `gram` chars window of the
//! system prompt is indexed; output windows that match are merged into spans
//! and spans of at least `min_chars` chars are reported.

use std::collections::HashSet;

use shield_config::DlpAction;
use shield_core::{Category, Finding, InspectCtx, Method};

use crate::engine::{Act, Hit, Scan, ScanFactory, Scanner};

pub const DETECTOR: &str = "dlp.leak";
pub const RULE_SYSTEM_PROMPT: &str = "dlp.leak.system_prompt";

const GRAM: usize = 24;

/// Normalised chars with the byte range each one covers in the source.
fn normalize(s: &str) -> Vec<(char, usize, usize)> {
    let mut out: Vec<(char, usize, usize)> = Vec::new();
    for (i, c) in s.char_indices() {
        let e = i + c.len_utf8();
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

pub struct LeakScanner {
    grams: HashSet<Vec<char>>,
    min_chars: usize,
    action: DlpAction,
}

impl LeakScanner {
    pub fn new(system_prompt: &str, min_chars: usize, action: DlpAction) -> Option<Self> {
        let min_chars = min_chars.max(GRAM);
        let norm: Vec<char> = normalize(system_prompt).into_iter().map(|t| t.0).collect();
        if norm.len() < min_chars {
            return None;
        }
        let grams = norm.windows(GRAM).map(<[char]>::to_vec).collect();
        Some(Self {
            grams,
            min_chars,
            action,
        })
    }
}

impl Scanner for LeakScanner {
    fn holdback(&self) -> usize {
        self.min_chars + GRAM
    }

    fn context(&self) -> usize {
        0
    }

    fn scan(&mut self, buf: &str, from: usize, _final: bool) -> Scan {
        let norm = normalize(&buf[from..]);
        let mut hits = Vec::new();
        if norm.len() < GRAM {
            return Scan {
                hits,
                open_from: None,
            };
        }
        let chars: Vec<char> = norm.iter().map(|t| t.0).collect();
        // covered[i]: normalised char i belongs to a matching window
        let mut run_start: Option<usize> = None;
        let mut run_end = 0usize;
        let mut spans: Vec<(usize, usize)> = Vec::new();
        for (i, w) in chars.windows(GRAM).enumerate() {
            if self.grams.contains(w) {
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
        Scan {
            hits,
            open_from: None,
        }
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
