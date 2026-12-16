//! Hold-back windowing engine shared by all pattern based inspectors.
//!
//! A [`Scanner`] only has to find [`Hit`]s in a buffer. The [`Windowed`]
//! inspector takes care of everything that makes the result independent of
//! how the stream was chunked:
//!
//! * text is released only once it is older than the hold-back window and no
//!   hit straddles the release boundary,
//! * hits that touch the end of the buffer are "tentative" (they might still
//!   grow) and are held back until more text arrives or the stream ends,
//! * a few chars of already released text are kept as look-behind context,
//! * finding spans are absolute byte offsets in the original stream.
//!
//! Invariant relied upon by scanners: every hit that starts before the
//! release boundary is complete in view, which holds when the hold-back is at
//! least the maximum hit length (or the scanner reports `open_from` while a
//! longer construct is still open).
//!
//! Hits inside code (tool-call arguments, markdown code) have their action
//! adjusted by their [`CodeRule`] before selection (see [`crate::codectx`]).

use shield_config::RedactInCode;
use shield_core::{
    Category, Finding, InspectCtx, InspectOutcome, Method, ResponseInspector,
    ResponseInspectorFactory,
};

use crate::codectx::CodeTracker;
pub use crate::codectx::{CodePolicy, CodeRule, TextKind};
use crate::util::Taken;

/// What to do with a hit.
#[derive(Debug, Clone, PartialEq)]
pub enum Act {
    /// Replace the hit range with this text (empty string removes it).
    Replace(String),
    /// Keep the text, only report.
    Alert,
    /// Stop the response.
    Block,
}

#[derive(Debug, Clone)]
pub struct Hit {
    pub start: usize,
    pub end: usize,
    /// End of the text the decision depended on (>= `end`).
    pub reach: usize,
    /// Higher wins when hits overlap with the same start.
    pub prio: u8,
    pub act: Act,
    pub finding: Finding,
    /// How the action changes inside code (default [`CodeRule::Content`]).
    pub code: CodeRule,
    /// High-confidence personal data (checksummed RRN, Luhn-valid card):
    /// `redact_in_code: high_confidence` still rewrites it inside code.
    pub sensitive: bool,
}

impl Hit {
    pub fn new(start: usize, end: usize, prio: u8, act: Act, finding: Finding) -> Self {
        Self {
            start,
            end,
            reach: end,
            prio,
            act,
            finding,
            code: CodeRule::default(),
            sensitive: false,
        }
    }

    /// Marks high-confidence personal data (see [`Hit::sensitive`]).
    pub fn with_sensitive(mut self, sensitive: bool) -> Self {
        self.sensitive = sensitive;
        self
    }

    /// A hit whose action applies inside code too ([`CodeRule::Always`]).
    pub fn always(start: usize, end: usize, prio: u8, act: Act, finding: Finding) -> Self {
        Self::new(start, end, prio, act, finding).with_code(CodeRule::Always)
    }

    pub fn with_reach(mut self, reach: usize) -> Self {
        self.reach = reach.max(self.end);
        self
    }

    pub fn with_code(mut self, rule: CodeRule) -> Self {
        self.code = rule;
        self
    }

    /// Reports instead of acting (the match is inert here).
    fn report_only(&mut self) {
        if self.act != Act::Alert {
            self.act = Act::Alert;
            self.note("not rendered here");
        }
    }

    /// A rewrite inside code follows `redact_in_code`.
    fn rewrite_in_code(&mut self, policy: CodePolicy) {
        if !matches!(self.act, Act::Replace(_)) {
            return;
        }
        match policy.redact_in_code {
            RedactInCode::Redact => {}
            RedactInCode::HighConfidence if self.sensitive => {
                self.note("inside code, redacted: high-confidence PII");
            }
            RedactInCode::HighConfidence | RedactInCode::Alert => {
                self.act = Act::Alert;
                self.note("inside code, not rewritten");
            }
            RedactInCode::Block => {
                self.act = Act::Block;
                self.note("inside code, blocked instead of rewritten");
            }
        }
    }

    fn note(&mut self, why: &str) {
        let ev = if self.finding.evidence.is_empty() {
            format!("({why})")
        } else {
            format!("{} ({why})", self.finding.evidence)
        };
        self.finding.evidence = shield_core::truncate_evidence(&ev);
    }
}

#[derive(Default)]
pub struct Scan {
    pub hits: Vec<Hit>,
    /// Start of a construct that may still be completed by future text.
    pub open_from: Option<usize>,
}

pub trait Scanner: Send {
    /// Minimum hold-back in chars.
    fn holdback(&self) -> usize;
    /// Chars of released text kept for look-behind.
    fn context(&self) -> usize {
        64
    }
    /// Scans `buf` (look-behind context + held text). Only hits starting at or
    /// after byte `from` are considered. `final_` is true at end of stream.
    fn scan(&mut self, buf: &str, from: usize, final_: bool) -> Scan;
    /// Called once per finalised hit in stream order. `None` drops the hit,
    /// `Some(extra)` keeps it and reports additional findings.
    fn on_final(&mut self, _hit: &mut Hit) -> Option<Vec<Finding>> {
        Some(Vec::new())
    }
    /// Called with the text released after each scan, in stream order
    /// (each char once), for scanners whose findings depend on text
    /// before the look-behind context (a table header).
    fn released(&mut self, _text: &str) {}
}

/// While more than this many bytes are held back (an open construct such as
/// an unterminated `<script>` or PEM block, a hit that may still grow),
/// a feed is scanned only once the text added since the last scan is at
/// least 1/[`RESCAN_DIVISOR`] of the held text. Scanning a held window
/// again for every small chunk made a stream quadratic in the window (a
/// 16 KiB window re-read for every 32 chars); deferred, each byte is
/// scanned a bounded number of times. Nothing is released while text is
/// held, so the output is the same, only found a few chunks later.
const DEFER_HELD_BYTES: usize = 2048;
/// See [`DEFER_HELD_BYTES`].
const RESCAN_DIVISOR: usize = 8;

/// Generic hold-back inspector around a [`Scanner`].
pub struct Windowed<S: Scanner> {
    scanner: S,
    buf: String,
    /// Bytes at the end of `buf` fed since the last scan.
    unscanned: usize,
    tail_len: usize,
    abs_base: usize,
    holdback: usize,
    context: usize,
    blocked: bool,
    kind: TextKind,
    policy: CodePolicy,
    /// Markdown code state at the start of the held text (`tail_len`).
    code: CodeTracker,
}

impl<S: Scanner> Windowed<S> {
    /// Markdown text with the default [`CodePolicy`].
    pub fn new(scanner: S, cfg_holdback: usize) -> Self {
        Self::with_code(
            scanner,
            cfg_holdback,
            TextKind::Markdown,
            CodePolicy::default(),
        )
    }

    pub fn with_code(scanner: S, cfg_holdback: usize, kind: TextKind, policy: CodePolicy) -> Self {
        let holdback = cfg_holdback.max(scanner.holdback());
        let context = scanner.context();
        Self {
            scanner,
            buf: String::new(),
            unscanned: 0,
            tail_len: 0,
            abs_base: 0,
            holdback,
            context,
            blocked: false,
            kind,
            policy,
            code: CodeTracker::default(),
        }
    }

    /// Adjusts the actions of hits that lie in code (see [`CodeRule`]).
    fn apply_code_rules(&self, hits: &mut [Hit], from: usize) {
        let acting = |h: &Hit| h.act != Act::Alert && h.code != CodeRule::Always;
        if !hits.iter().any(acting) {
            return;
        }
        match self.kind {
            TextKind::ToolArguments => {
                for h in hits.iter_mut().filter(|h| acting(h)) {
                    match h.code {
                        CodeRule::Rendered | CodeRule::Markup => h.report_only(),
                        CodeRule::Content => h.rewrite_in_code(self.policy),
                        CodeRule::Always => {}
                    }
                    self.keep_json_valid(h);
                }
            }
            TextKind::Combined => {
                for h in hits.iter_mut() {
                    if matches!(h.code, CodeRule::Rendered | CodeRule::Markup) {
                        h.report_only();
                    }
                }
            }
            TextKind::Markdown => {
                let mut idx: Vec<usize> = (0..hits.len())
                    .filter(|&i| {
                        matches!(hits[i].act, Act::Replace(_))
                            && matches!(hits[i].code, CodeRule::Content | CodeRule::Markup)
                    })
                    .collect();
                idx.sort_by_key(|&i| hits[i].start);
                let mut t = self.code.clone();
                let mut pos = from;
                for i in idx {
                    let s = hits[i].start;
                    if s > pos {
                        t.feed(&self.buf[pos..s]);
                        pos = s;
                    }
                    if t.in_code() {
                        hits[i].rewrite_in_code(self.policy);
                    }
                }
            }
        }
    }

    /// Tool-call arguments are JSON text: a rewrite whose span holds a
    /// quote or backslash, or starts right after an escaping backslash,
    /// could break the document, so it blocks instead.
    fn keep_json_valid(&self, h: &mut Hit) {
        let Act::Replace(r) = &h.act else {
            return;
        };
        let span = &self.buf[h.start..h.end];
        let escaped = self.buf.as_bytes()[..h.start]
            .iter()
            .rev()
            .take_while(|&&b| b == b'\\')
            .count()
            % 2
            == 1;
        if escaped || span.contains(['"', '\\']) || r.contains(['"', '\\']) {
            h.act = Act::Block;
            h.note("rewrite would break the tool-call JSON");
        }
    }

    fn process(&mut self, final_: bool) -> InspectOutcome {
        if self.blocked {
            return InspectOutcome::blocked(Vec::new());
        }
        let from = self.tail_len;
        let len = self.buf.len();
        let mut scan = self.scanner.scan(&self.buf, from, final_);
        scan.hits
            .retain(|h| h.start >= from && h.start < h.end && h.end <= len);
        self.apply_code_rules(&mut scan.hits, from);
        let hits = select(scan.hits);

        let mut b = if final_ {
            len
        } else {
            let mut b = match self
                .buf
                .char_indices()
                .rev()
                .nth(self.holdback.saturating_sub(1))
            {
                Some((i, _)) if self.holdback > 0 => i,
                _ if self.holdback == 0 => len,
                _ => 0,
            };
            b = b.max(from);
            if let Some(o) = scan.open_from {
                b = b.min(o.max(from));
            }
            for h in &hits {
                let r = h.reach.max(h.end);
                if r >= len || (h.start < b && r > b) {
                    b = b.min(h.start);
                }
            }
            b.max(from)
        };
        if b < from {
            b = from;
        }

        let mut out = String::new();
        let mut findings = Vec::new();
        let mut cursor = from;
        for mut h in hits {
            if h.start >= b {
                break;
            }
            let Some(extra) = self.scanner.on_final(&mut h) else {
                continue;
            };
            out.push_str(&self.buf[cursor..h.start]);
            let mut f = h.finding;
            f.span = Some(self.abs_base + h.start..self.abs_base + h.end);
            findings.push(f);
            findings.extend(extra);
            match h.act {
                Act::Replace(r) => out.push_str(&r),
                Act::Alert => out.push_str(&self.buf[h.start..h.end]),
                Act::Block => {
                    self.blocked = true;
                    return InspectOutcome::blocked(findings);
                }
            }
            cursor = h.end;
        }
        out.push_str(&self.buf[cursor..b]);
        self.scanner.released(&self.buf[from..b]);
        if self.kind == TextKind::Markdown {
            self.code.feed(&self.buf[from..b]);
        }

        // keep `context` chars before `b` as look-behind
        let ts = if self.context == 0 {
            b
        } else {
            self.buf[..b]
                .char_indices()
                .rev()
                .nth(self.context - 1)
                .map_or(0, |(i, _)| i)
        };
        self.buf.drain(..ts);
        self.abs_base += ts;
        self.tail_len = b - ts;

        InspectOutcome {
            emit_text: out,
            findings,
            block: false,
        }
    }
}

impl<S: Scanner> ResponseInspector for Windowed<S> {
    fn feed(&mut self, chunk: &str) -> InspectOutcome {
        if self.blocked {
            return InspectOutcome::blocked(Vec::new());
        }
        self.buf.push_str(chunk);
        self.unscanned += chunk.len();
        let held = self.buf.len() - self.tail_len - self.unscanned;
        if held > DEFER_HELD_BYTES && self.unscanned * RESCAN_DIVISOR < held {
            return InspectOutcome::default();
        }
        self.unscanned = 0;
        self.process(false)
    }

    fn finish(&mut self) -> InspectOutcome {
        self.unscanned = 0;
        let out = self.process(true);
        self.buf.clear();
        self.tail_len = 0;
        out
    }
}

/// Blocks win over everything, then leftmost / highest priority / longest.
fn select(mut hits: Vec<Hit>) -> Vec<Hit> {
    hits.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then(b.prio.cmp(&a.prio))
            .then(b.end.cmp(&a.end))
    });
    if hits.len() < 2 {
        return hits;
    }
    let mut taken = Taken::default();
    let mut keep = vec![false; hits.len()];
    for blocks in [true, false] {
        for (h, keep) in hits.iter().zip(&mut keep) {
            if (h.act == Act::Block) == blocks {
                *keep = taken.claim(h.start, h.end);
            }
        }
    }
    // (still ordered by start)
    let mut keep = keep.into_iter();
    hits.retain(|_| keep.next().unwrap_or(false));
    hits
}

/// Factory building a [`Windowed`] inspector from a per-request scanner.
pub struct ScanFactory<F> {
    id: &'static str,
    holdback: usize,
    make: F,
    policy: CodePolicy,
}

impl<F> ScanFactory<F>
where
    F: Fn(&InspectCtx) -> Option<Box<dyn Scanner>> + Send + Sync,
{
    pub fn new(id: &'static str, holdback: usize, make: F) -> Self {
        Self {
            id,
            holdback,
            make,
            policy: CodePolicy::default(),
        }
    }

    /// Sets the code-context policy (default: rewrites in code are alerts).
    pub fn with_code_policy(mut self, policy: CodePolicy) -> Self {
        self.policy = policy;
        self
    }
}

struct Boxed(Box<dyn Scanner>);

impl Scanner for Boxed {
    fn holdback(&self) -> usize {
        self.0.holdback()
    }
    fn context(&self) -> usize {
        self.0.context()
    }
    fn scan(&mut self, buf: &str, from: usize, final_: bool) -> Scan {
        self.0.scan(buf, from, final_)
    }
    fn on_final(&mut self, hit: &mut Hit) -> Option<Vec<Finding>> {
        self.0.on_final(hit)
    }
    fn released(&mut self, text: &str) {
        self.0.released(text)
    }
}

impl<F> ResponseInspectorFactory for ScanFactory<F>
where
    F: Fn(&InspectCtx) -> Option<Box<dyn Scanner>> + Send + Sync,
{
    fn id(&self) -> &'static str {
        self.id
    }
    fn create(&self, ctx: &InspectCtx) -> Option<Box<dyn ResponseInspector>> {
        let s = (self.make)(ctx)?;
        Some(Box::new(Windowed::with_code(
            Boxed(s),
            self.holdback,
            TextKind::of(ctx),
            self.policy,
        )))
    }
}

/// Builds a finding with masked evidence.
pub fn finding(
    detector: &str,
    rule_id: &str,
    category: Category,
    method: Method,
    score: f32,
    evidence: &str,
) -> Finding {
    Finding::new(detector, rule_id, category, method, score).with_evidence(evidence)
}

#[cfg(test)]
mod tests {
    use super::*;
    use shield_core::{Category, Method};

    /// The definition of the choice, comparing every hit with every chosen
    /// one.
    fn select_by_comparing(mut hits: Vec<Hit>) -> Vec<Hit> {
        hits.sort_by(|a, b| {
            a.start
                .cmp(&b.start)
                .then(b.prio.cmp(&a.prio))
                .then(b.end.cmp(&a.end))
        });
        let mut chosen: Vec<Hit> = Vec::new();
        for blocks in [true, false] {
            for h in hits.iter().filter(|h| (h.act == Act::Block) == blocks) {
                if !chosen.iter().any(|c| c.start < h.end && h.start < c.end) {
                    chosen.push(h.clone());
                }
            }
        }
        chosen.sort_by_key(|h| h.start);
        chosen
    }

    #[test]
    fn select_agrees_with_comparing_every_hit() {
        let mut x = 3u64;
        let mut below = |n: usize| {
            x = x
                .wrapping_mul(0x5851_F42D_4C95_7F2D)
                .wrapping_add(0x1405_7B7E);
            (x >> 33) as usize % n
        };
        for round in 0..4000 {
            let len = [10, 80, 600][round % 3];
            let hits: Vec<Hit> = (0..below(50))
                .map(|i| {
                    let s = below(len);
                    let act = match below(4) {
                        0 => Act::Block,
                        1 => Act::Alert,
                        _ => Act::Replace("x".into()),
                    };
                    // (the number tells hits with the same span apart)
                    let f = Finding::new("t", "t", Category::Canary, Method::Deterministic, 1.0)
                        .with_evidence(i.to_string());
                    let prio = [10, 50, 50, 90][below(4)];
                    Hit::new(s, s + 1 + below(len / 5), prio, act, f)
                })
                .collect();
            let show = |v: Vec<Hit>| -> Vec<_> {
                v.into_iter()
                    .map(|h| (h.start, h.end, h.prio, h.finding.evidence))
                    .collect()
            };
            assert_eq!(
                show(select(hits.clone())),
                show(select_by_comparing(hits.clone())),
                "round {round}"
            );
        }
    }
}
