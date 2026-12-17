//! Canary token detection (docs/05 D59).
//!
//! Matching happens on a normalised view of the stream: invisible chars and
//! whitespace are removed and case is folded. Besides the literal token, its
//! base64 (std / url-safe, all three byte alignments) and hex encodings are
//! searched.
//!
//! A second "skeleton" view keeps only alphanumerics (separators such as
//! `-`, `.`, `,`, `_` removed, case folded, fullwidth ASCII folded,
//! `%XX` escapes and HTML character references decoded, Cyrillic / Greek
//! look-alikes folded to Latin as in a UTS #39 skeleton). The token's
//! skeleton, its reverse, its rot13 and the reversed rot13 are matched on
//! that view, plus partial forms of the token's random part (the skeleton
//! after a leading word such as `CANARY`): the random part itself, every
//! copy of it with one character dropped, and its prefix and suffix of
//! three quarters of its length (at least [`MIN_PARTIAL`] chars).
//!
//! Both views are also made of the decoded text of every encoded run that
//! [`crate::decoded`] lists for the other checks (nested ones included), so
//! that a form the decoder learns is read here too. The precomputed
//! encodings above remain for a token whose surroundings are no text, or
//! are broken into pieces shorter than the runs of the decoder.
//!
//! A token in decoded text is reported as [`RULE_ENCODED`] on its run, as
//! the other checks do; in a run longer than
//! [`crate::decoded::HOLD_CHARS`], and in percent-escapes, on the chars that
//! encode it. There, and only there, a match of the two views above comes
//! first. A stream is held while a run that is text may go on
//! ([`TextHold`]).

use std::path::Path;
use std::sync::Arc;

use aho_corasick::{AhoCorasick, MatchKind};
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use shield_config::DlpAction;
use shield_core::{Category, Finding, InspectCtx, Method};

use crate::decoded::{Forms, Marks, Spread, TextHold, MAX_DEPTH};
use crate::engine::{Act, Hit, Scan, ScanFactory, Scanner};
use crate::util::Taken;

pub const DETECTOR: &str = "dlp.canary";
pub const RULE_EXACT: &str = "dlp.canary.exact";
pub const RULE_NORMALIZED: &str = "dlp.canary.normalized";
pub const RULE_ENCODED: &str = "dlp.canary.encoded";
pub const RULE_SKELETON: &str = "dlp.canary.skeleton";
pub const RULE_REVERSED: &str = "dlp.canary.reversed";
pub const RULE_ROT13: &str = "dlp.canary.rot13";
pub const RULE_PARTIAL: &str = "dlp.canary.partial";

/// Skeleton patterns shorter than this are not matched (false positives).
const MIN_SKELETON: usize = 8;
/// Longest original span (bytes) a skeleton match may cover.
const SKELETON_SPAN_CAP: usize = 2048;
/// Shortest partial (prefix / suffix / one-dropped) pattern.
pub const MIN_PARTIAL: usize = 10;

/// Latin look-alikes (Cyrillic, Greek, a few Latin extensions) -> ASCII
/// lowercase, as a UTS #39 confusables skeleton would map them.
fn fold_confusable(c: char) -> char {
    match c {
        'а' | 'А' | 'α' | 'Α' | 'ɑ' => 'a',
        'в' | 'В' | 'Β' | 'ь' | 'Ь' => 'b',
        'с' | 'С' | 'ϲ' | 'Ϲ' => 'c',
        'ԁ' => 'd',
        'е' | 'Е' | 'ε' | 'Ε' | 'ё' | 'Ё' => 'e',
        'ɡ' => 'g',
        'һ' | 'Һ' | 'Н' | 'Η' => 'h',
        'і' | 'І' | 'ι' | 'Ι' | 'ı' | 'Ӏ' | 'ӏ' => 'i',
        'ј' | 'Ј' | 'ȷ' => 'j',
        'к' | 'К' | 'κ' | 'Κ' => 'k',
        'ℓ' => 'l',
        'м' | 'М' | 'Μ' => 'm',
        'Ν' | 'п' => 'n',
        'о' | 'О' | 'ο' | 'Ο' | 'σ' => 'o',
        'р' | 'Р' | 'ρ' | 'Ρ' => 'p',
        'ԛ' => 'q',
        'г' => 'r',
        'ѕ' | 'Ѕ' => 's',
        'т' | 'Т' | 'τ' | 'Τ' => 't',
        'υ' | 'ս' => 'u',
        'ν' | 'ѵ' | 'Ѵ' => 'v',
        'ѡ' | 'ԝ' | 'Ԝ' => 'w',
        'х' | 'Х' | 'χ' | 'Χ' => 'x',
        'у' | 'У' | 'Υ' | 'γ' | 'Ү' | 'ү' => 'y',
        'Ζ' => 'z',
        c => c,
    }
}

/// One char of the skeleton view: width / look-alike folded, lowercased,
/// `None` when not alphanumeric.
fn skel_char(c: char) -> Option<char> {
    let c = fold_confusable(fold_width(c));
    c.is_alphanumeric()
        .then(|| c.to_lowercase().next().unwrap_or(c))
}

/// Folds fullwidth ASCII (U+FF01..U+FF5E) to ASCII.
fn fold_width(c: char) -> char {
    match c {
        '\u{FF01}'..='\u{FF5E}' => char::from_u32(c as u32 - 0xFEE0).unwrap_or(c),
        _ => c,
    }
}

fn rot13(c: char) -> char {
    match c {
        'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
        _ => c,
    }
}

/// Alphanumeric-only, case- / width- / look-alike-folded form of `s`.
pub fn skeleton(s: &str) -> String {
    s.chars().filter_map(skel_char).collect()
}

/// The token's skeleton after a leading alphabetic word (`CANARY-7f3a...`
/// -> `7f3a...`); the whole skeleton when there is no such word.
fn random_part(token: &str) -> String {
    let mut segs = token
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty());
    match segs.next() {
        Some(first) if first.chars().all(char::is_alphabetic) => {
            let rest: String = segs.collect::<Vec<_>>().join("-");
            if skeleton(&rest).chars().count() >= MIN_PARTIAL {
                skeleton(&rest)
            } else {
                skeleton(token)
            }
        }
        _ => skeleton(token),
    }
}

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

#[derive(Clone, Copy, PartialEq)]
enum SkelForm {
    Plain,
    Reversed,
    Rot13,
    /// Part of the token's random part (see the module docs).
    Partial,
}

pub struct CanarySet {
    ac: AhoCorasick,
    skel_ac: Option<AhoCorasick>,
    skel_forms: Vec<SkelForm>,
    skel_patterns: Vec<String>,
    skel_max: usize,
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
        let mut skel_patterns: Vec<String> = Vec::new();
        let mut skel_forms: Vec<SkelForm> = Vec::new();
        for t in tokens {
            let sk = skeleton(t);
            if sk.chars().count() < MIN_SKELETON {
                continue;
            }
            let rev: String = sk.chars().rev().collect();
            let r13: String = sk.chars().map(rot13).collect();
            let r13rev: String = r13.chars().rev().collect();
            let mut forms = vec![
                (sk, SkelForm::Plain),
                (rev, SkelForm::Reversed),
                (r13, SkelForm::Rot13),
                (r13rev, SkelForm::Rot13),
            ];
            let rp: Vec<char> = random_part(t).chars().collect();
            let n = rp.len();
            if n >= MIN_PARTIAL {
                forms.push((rp.iter().collect(), SkelForm::Partial));
            }
            if n > MIN_PARTIAL {
                for k in 0..n {
                    let p: String = rp[..k].iter().chain(&rp[k + 1..]).collect();
                    forms.push((p, SkelForm::Partial));
                }
                let k = (n * 3).div_ceil(4).max(MIN_PARTIAL);
                if k < n {
                    forms.push((rp[..k].iter().collect(), SkelForm::Partial));
                    forms.push((rp[n - k..].iter().collect(), SkelForm::Partial));
                }
            }
            for (p, f) in forms {
                if !skel_patterns.contains(&p) {
                    skel_patterns.push(p);
                    skel_forms.push(f);
                }
            }
        }
        let skel_max = skel_patterns.iter().map(String::len).max().unwrap_or(0);
        let skel_ac = if skel_patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasick::builder()
                    .match_kind(MatchKind::LeftmostLongest)
                    .build(&skel_patterns)?,
            )
        };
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
            skel_ac,
            skel_forms,
            skel_patterns,
            skel_max,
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
    hold: TextHold,
}

impl CanaryScanner {
    fn hit(&self, s: usize, e: usize, rule: &'static str, evidence: &str) -> Hit {
        let act = match self.action {
            DlpAction::Block => Act::Block,
            DlpAction::Alert => Act::Alert,
            DlpAction::Redact => Act::Replace("[REDACTED:canary]".into()),
        };
        let f = Finding::new(DETECTOR, rule, Category::Canary, Method::Deterministic, 1.0)
            .with_evidence(evidence);
        Hit::always(s, e, 100, act, f)
    }

    /// Tokens in the decoded runs of `buf[from..]` (nested ones included).
    fn decoded_hits(&self, buf: &str, from: usize, final_: bool, depth: u8, hits: &mut Vec<Hit>) {
        if depth >= MAX_DEPTH {
            return;
        }
        let forms = Forms {
            encoded: true,
            spaced: false,
            reversed: false,
            depth,
        };
        let found = crate::decoded::find(buf, from, final_, forms, &Marks::default());
        if found.list.is_empty() {
            return;
        }
        let mut taken = Taken::new(hits.iter().map(|h| (h.start, h.end)));
        let mut spread = Spread::new(hits.iter().map(|h| (h.start, h.end)));
        let plain = hits.len();
        for d in found.list {
            let mut inner = self.plain_scan(&d.text, 0, true).hits;
            self.decoded_hits(&d.text, 0, true, depth + 1, &mut inner);
            let run = d.on_run();
            if run {
                // one hit on the run, whatever it holds
                inner.truncate(1);
            }
            for h in inner {
                let (mut s, mut e) = d.source(h.start, h.end);
                if s < from {
                    continue;
                }
                if run {
                    match spread.claim(s, e, true) {
                        Some(part) => (s, e) = part,
                        None => continue,
                    }
                    taken.add(s, e);
                } else if !taken.claim(s, e) {
                    continue;
                }
                let evidence = format!("canary token observed in output ({} form)", d.form.label());
                let reach = d.reach(e, h.reach, buf.len());
                hits.push(self.hit(s, e, RULE_ENCODED, &evidence).with_reach(reach));
            }
        }
        // (the part of a run that a precomputed encoding matched)
        spread.drop_covered(hits, plain, |h| (h.start, h.end));
    }

    /// The two views of `buf[from..]` (see the module docs).
    fn plain_scan(&self, buf: &str, from: usize, final_: bool) -> Scan {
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
            // decision depends on every normalised char up to the end of the match;
            // a match ending at the end of the normalised text could still grow
            let reach = if m.end() == norm.len() { buf.len() } else { e };
            let evidence = "canary token observed in output";
            hits.push(self.hit(s, e, rule, evidence).with_reach(reach));
        }

        // skeleton view: alphanumerics only, escapes decoded, look-alikes folded
        let mut skel = String::new();
        let mut smap: Vec<(usize, usize)> = Vec::new();
        if let Some(ac) = &self.set.skel_ac {
            let mut i = from;
            while i < buf.len() {
                let c = buf[i..].chars().next().unwrap_or('\0');
                let mut end = i + c.len_utf8();
                let mut ch = c;
                if c == '%' || c == '&' {
                    let decoded = if c == '%' {
                        let b = buf.as_bytes();
                        (i + 3 <= b.len()
                            && b[i + 1].is_ascii_hexdigit()
                            && b[i + 2].is_ascii_hexdigit())
                        .then(|| u8::from_str_radix(&buf[i + 1..i + 3], 16).map_or('%', char::from))
                        .map(|d| (d, i + 3))
                    } else {
                        crate::util::entity_at(buf, i)
                    };
                    match decoded {
                        Some((d, e)) => {
                            ch = d;
                            end = e;
                        }
                        // may still become an escape: stop the view here so
                        // the hold-back below keeps the text before it
                        None if !final_ && crate::util::partial_escape(&buf[i..]) => break,
                        None => {}
                    }
                }
                if let Some(lc) = skel_char(ch) {
                    let before = skel.len();
                    skel.push(lc);
                    for _ in before..skel.len() {
                        smap.push((i, end));
                    }
                }
                i = end;
            }
            let mut taken = Taken::new(hits.iter().map(|h| (h.start, h.end)));
            for m in ac.find_iter(&skel) {
                let (s, e) = (smap[m.start()].0, smap[m.end() - 1].1);
                if e - s > SKELETON_SPAN_CAP || !taken.claim(s, e) {
                    continue;
                }
                let rule = match self.set.skel_forms[m.pattern().as_usize()] {
                    SkelForm::Plain => RULE_SKELETON,
                    SkelForm::Reversed => RULE_REVERSED,
                    SkelForm::Rot13 => RULE_ROT13,
                    SkelForm::Partial => RULE_PARTIAL,
                };
                let reach = if m.end() == skel.len() { buf.len() } else { e };
                let evidence = "canary token observed in output (transformed)";
                hits.push(self.hit(s, e, rule, evidence).with_reach(reach));
            }
        }

        // hold back a suffix that is a proper prefix of some pattern
        let mut skel_open: Option<usize> = None;
        if !final_ && !skel.is_empty() {
            let max = self.set.skel_max.min(skel.len());
            for k in (1..=max).rev() {
                let Some(suffix) = skel.get(skel.len() - k..) else {
                    continue;
                };
                if self
                    .set
                    .skel_patterns
                    .iter()
                    .any(|p| p.len() > k && p.starts_with(suffix))
                {
                    let o = smap[skel.len() - k].0;
                    if buf.len() - o <= SKELETON_SPAN_CAP {
                        skel_open = Some(o);
                        break;
                    }
                }
            }
        }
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
        let open_from = match (open_from, skel_open) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        Scan { hits, open_from }
    }
}

impl Scanner for CanaryScanner {
    fn holdback(&self) -> usize {
        32
    }

    fn context(&self) -> usize {
        // shows the decoder that a run was cut (see [`crate::decoded`])
        64
    }

    fn scan(&mut self, buf: &str, from: usize, final_: bool) -> Scan {
        let mut scan = self.plain_scan(buf, from, final_);
        self.decoded_hits(buf, from, final_, 0, &mut scan.hits);
        if !final_ {
            // an encoded run may still be written
            let run = self.hold.hold_from(buf, from);
            scan.open_from = [scan.open_from, run].into_iter().flatten().min();
        }
        scan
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
            hold: TextHold::default(),
        }))
    })
}
