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

use shield_core::{
    Category, Finding, InspectCtx, InspectOutcome, Method, ResponseInspector,
    ResponseInspectorFactory,
};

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
        }
    }

    pub fn with_reach(mut self, reach: usize) -> Self {
        self.reach = reach.max(self.end);
        self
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
}

/// Generic hold-back inspector around a [`Scanner`].
pub struct Windowed<S: Scanner> {
    scanner: S,
    buf: String,
    tail_len: usize,
    abs_base: usize,
    holdback: usize,
    context: usize,
    blocked: bool,
}

impl<S: Scanner> Windowed<S> {
    pub fn new(scanner: S, cfg_holdback: usize) -> Self {
        let holdback = cfg_holdback.max(scanner.holdback());
        let context = scanner.context();
        Self {
            scanner,
            buf: String::new(),
            tail_len: 0,
            abs_base: 0,
            holdback,
            context,
            blocked: false,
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
        self.process(false)
    }

    fn finish(&mut self) -> InspectOutcome {
        let out = self.process(true);
        self.buf.clear();
        self.tail_len = 0;
        out
    }
}

fn overlaps(chosen: &[Hit], h: &Hit) -> bool {
    chosen.iter().any(|c| c.start < h.end && h.start < c.end)
}

/// Blocks win over everything, then leftmost / highest priority / longest.
fn select(mut hits: Vec<Hit>) -> Vec<Hit> {
    hits.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then(b.prio.cmp(&a.prio))
            .then(b.end.cmp(&a.end))
    });
    let mut chosen: Vec<Hit> = Vec::new();
    for h in hits.iter().filter(|h| h.act == Act::Block) {
        if !overlaps(&chosen, h) {
            chosen.push(h.clone());
        }
    }
    for h in hits.iter().filter(|h| h.act != Act::Block) {
        if !overlaps(&chosen, h) {
            chosen.push(h.clone());
        }
    }
    chosen.sort_by_key(|h| h.start);
    chosen
}

/// Factory building a [`Windowed`] inspector from a per-request scanner.
pub struct ScanFactory<F> {
    id: &'static str,
    holdback: usize,
    make: F,
}

impl<F> ScanFactory<F>
where
    F: Fn(&InspectCtx) -> Option<Box<dyn Scanner>> + Send + Sync,
{
    pub fn new(id: &'static str, holdback: usize, make: F) -> Self {
        Self { id, holdback, make }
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
        Some(Box::new(Windowed::new(Boxed(s), self.holdback)))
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
