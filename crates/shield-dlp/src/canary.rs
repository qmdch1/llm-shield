//! Canary token detection (docs/05 D59).
//!
//! Matching happens on a normalised view of the stream: invisible chars and
//! whitespace are removed and case is folded. Besides the literal token, its
//! base64 (std / url-safe, all three byte alignments) and hex encodings are
//! searched.

use std::path::Path;
use std::sync::Arc;

use aho_corasick::{AhoCorasick, MatchKind};
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use shield_config::DlpAction;
use shield_core::{Category, Finding, InspectCtx, Method};

use crate::engine::{Act, Hit, Scan, ScanFactory, Scanner};

pub const DETECTOR: &str = "dlp.canary";
pub const RULE_EXACT: &str = "dlp.canary.exact";
pub const RULE_NORMALIZED: &str = "dlp.canary.normalized";
pub const RULE_ENCODED: &str = "dlp.canary.encoded";

/// Chars dropped by normalisation.
pub fn is_ignorable(c: char) -> bool {
    c.is_whitespace()
        || matches!(c,
            '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}' | '\u{FEFF}' | '\u{00AD}' | '\u{180E}' | '\u{034F}'
            | '\u{061C}' | '\u{E0000}'..='\u{E007F}' | '\u{FE00}'..='\u{FE0F}')
}

pub fn normalize(s: &str) -> String {
    s.chars()
        .filter(|c| !is_ignorable(*c))
        .flat_map(char::to_lowercase)
        .collect()
}

#[derive(Clone, Copy, PartialEq)]
enum Form {
    Literal,
    Encoded,
}

pub struct CanarySet {
    ac: AhoCorasick,
    /// pattern index -> (form, original token index)
    forms: Vec<(Form, usize)>,
    patterns: Vec<String>,
    max_len: usize,
}

impl CanarySet {
    pub fn new(tokens: &[String]) -> anyhow::Result<Self> {
        let mut patterns = Vec::new();
        let mut forms = Vec::new();
        for (i, t) in tokens.iter().enumerate() {
            let lit = normalize(t);
            if lit.chars().count() < 6 {
                anyhow::bail!("canary token #{i} is too short (min 6 chars)");
            }
            let mut push = |p: String, f: Form| {
                if p.len() >= 6 && !patterns.contains(&p) {
                    patterns.push(p);
                    forms.push((f, i));
                }
            };
            push(lit, Form::Literal);
            push(normalize(&hex::encode(t.as_bytes())), Form::Encoded);
            for off in 0..3usize {
                // base64 of the token embedded at byte offset `off`: drop the
                // chars that depend on neighbouring bytes
                let mut prefixed = vec![b'A'; off];
                prefixed.extend_from_slice(t.as_bytes());
                for eng in [&STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
                    let enc = Engine::encode(eng, &prefixed);
                    let skip_head = (off * 8).div_ceil(6);
                    let tail_bytes = prefixed.len() % 3;
                    let drop_tail = match tail_bytes {
                        0 => 0,
                        1 => 2,
                        _ => 1,
                    };
                    if enc.len() > skip_head + drop_tail {
                        let core = &enc[skip_head..enc.len() - drop_tail];
                        // first char may depend on the previous byte when off>0
                        let core = if off > 0 && !core.is_empty() {
                            &core[1..]
                        } else {
                            core
                        };
                        push(normalize(core), Form::Encoded);
                    }
                }
            }
        }
        let max_len = patterns
            .iter()
            .map(|p| p.chars().count())
            .max()
            .unwrap_or(0);
        let ac = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&patterns)?;
        Ok(Self {
            ac,
            forms,
            patterns,
            max_len,
        })
    }

    /// Reads one token per line (`#` comments and blank lines ignored).
    pub fn from_file(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            anyhow::anyhow!("cannot read canary tokens file {}: {e}", path.display())
        })?;
        let tokens: Vec<String> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_string)
            .collect();
        Self::from_tokens(&tokens)
    }

    pub fn from_tokens(tokens: &[String]) -> anyhow::Result<Self> {
        Self::new(tokens)
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }
}

pub struct CanaryScanner {
    set: Arc<CanarySet>,
    action: DlpAction,
}

impl Scanner for CanaryScanner {
    fn holdback(&self) -> usize {
        32
    }

    fn context(&self) -> usize {
        0
    }

    fn scan(&mut self, buf: &str, from: usize, final_: bool) -> Scan {
        // normalised view with a map back to byte offsets
        let mut norm = String::new();
        let mut map: Vec<(usize, usize)> = Vec::new(); // per norm byte: (orig start, orig end)
        for (i, c) in buf[from..].char_indices() {
            if is_ignorable(c) {
                continue;
            }
            let (s, e) = (from + i, from + i + c.len_utf8());
            for lc in c.to_lowercase() {
                let before = norm.len();
                norm.push(lc);
                for _ in before..norm.len() {
                    map.push((s, e));
                }
            }
        }
        let mut hits = Vec::new();
        for m in self.set.ac.find_iter(&norm) {
            let (s, e) = (map[m.start()].0, map[m.end() - 1].1);
            let (form, _) = self.set.forms[m.pattern().as_usize()];
            let literal = form == Form::Literal;
            let exact = literal && buf[s..e] == *self.set.patterns[m.pattern().as_usize()];
            let rule = if exact {
                RULE_EXACT
            } else if literal {
                RULE_NORMALIZED
            } else {
                RULE_ENCODED
            };
            let act = match self.action {
                DlpAction::Block => Act::Block,
                DlpAction::Alert => Act::Alert,
                DlpAction::Redact => Act::Replace("[REDACTED:canary]".into()),
            };
            let f = Finding::new(DETECTOR, rule, Category::Canary, Method::Deterministic, 1.0)
                .with_evidence("canary token observed in output");
            // decision depends on every normalised char up to the end of the match;
            // a match ending at the end of the normalised text could still grow
            let reach = if m.end() == norm.len() { buf.len() } else { e };
            hits.push(Hit::new(s, e, 100, act, f).with_reach(reach));
        }

        // hold back a suffix that is a proper prefix of some pattern
        let open_from = if final_ || norm.is_empty() {
            None
        } else {
            let mut best: Option<usize> = None; // smallest norm index
            let max = self.set.max_len.min(norm.len());
            for k in (1..=max).rev() {
                let Some(suffix) = norm.get(norm.len() - k..) else {
                    continue;
                };
                if self
                    .set
                    .patterns
                    .iter()
                    .any(|p| p.len() > k && p.starts_with(suffix))
                {
                    best = Some(norm.len() - k);
                    break;
                }
            }
            best.map(|i| map[i].0)
        };
        Scan { hits, open_from }
    }
}

pub fn factory(
    set: Arc<CanarySet>,
    action: DlpAction,
    holdback: usize,
) -> ScanFactory<impl Fn(&InspectCtx) -> Option<Box<dyn Scanner>> + Send + Sync> {
    ScanFactory::new("dlp.canary", holdback, move |_| {
        Some(Box::new(CanaryScanner {
            set: set.clone(),
            action,
        }))
    })
}
