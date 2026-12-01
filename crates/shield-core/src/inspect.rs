//! Response / stream inspection extension point (DLP, canary, markdown exfil).
//!
//! An inspector is created per request (and per choice index) and fed the
//! response text incrementally. It may hold back text (e.g. the last N chars
//! so patterns spanning chunk boundaries can be detected) and rewrite it
//! (redaction) before it is released to the client.

use crate::types::{Finding, InspectCtx};

/// Result of feeding text to a [`ResponseInspector`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct InspectOutcome {
    /// Text that is safe to release to the client now (possibly redacted).
    pub emit_text: String,
    pub findings: Vec<Finding>,
    /// Stop the response. The proxy sends a `content_filter` termination.
    pub block: bool,
}

impl InspectOutcome {
    pub fn pass(text: impl Into<String>) -> Self {
        Self {
            emit_text: text.into(),
            ..Default::default()
        }
    }

    pub fn blocked(findings: Vec<Finding>) -> Self {
        Self {
            emit_text: String::new(),
            findings,
            block: true,
        }
    }
}

/// Stateful per-request inspector.
pub trait ResponseInspector: Send {
    /// Feeds the next piece of response text.
    fn feed(&mut self, chunk: &str) -> InspectOutcome;
    /// End of response: flush any held-back text.
    fn finish(&mut self) -> InspectOutcome;
}

/// Creates a fresh [`ResponseInspector`] for each response (and choice index).
pub trait ResponseInspectorFactory: Send + Sync {
    fn id(&self) -> &'static str;
    /// Returns `None` if this inspector does not apply to the request
    /// (e.g. `/v1/embeddings`).
    fn create(&self, ctx: &InspectCtx) -> Option<Box<dyn ResponseInspector>>;
}

/// Runs several inspectors in sequence: the `emit_text` of one is fed into
/// the next. Once any inspector blocks, the chain stays blocked.
#[derive(Default)]
pub struct InspectorChain {
    inspectors: Vec<Box<dyn ResponseInspector>>,
    blocked: bool,
}

impl InspectorChain {
    pub fn new(inspectors: Vec<Box<dyn ResponseInspector>>) -> Self {
        Self {
            inspectors,
            blocked: false,
        }
    }

    /// Builds a chain from factories for the given context.
    pub fn from_factories(
        factories: &[std::sync::Arc<dyn ResponseInspectorFactory>],
        ctx: &InspectCtx,
    ) -> Self {
        Self::new(factories.iter().filter_map(|f| f.create(ctx)).collect())
    }

    pub fn is_empty(&self) -> bool {
        self.inspectors.is_empty()
    }

    pub fn is_blocked(&self) -> bool {
        self.blocked
    }

    pub fn feed(&mut self, chunk: &str) -> InspectOutcome {
        if self.blocked {
            return InspectOutcome::blocked(Vec::new());
        }
        let mut text = chunk.to_string();
        let mut findings = Vec::new();
        for insp in &mut self.inspectors {
            if text.is_empty() {
                break;
            }
            let out = insp.feed(&text);
            findings.extend(out.findings);
            if out.block {
                self.blocked = true;
                return InspectOutcome::blocked(findings);
            }
            text = out.emit_text;
        }
        InspectOutcome {
            emit_text: text,
            findings,
            block: false,
        }
    }

    pub fn finish(&mut self) -> InspectOutcome {
        if self.blocked {
            return InspectOutcome::blocked(Vec::new());
        }
        let mut carry = String::new();
        let mut findings = Vec::new();
        for insp in &mut self.inspectors {
            let mut out_text = String::new();
            if !carry.is_empty() {
                let o = insp.feed(&carry);
                findings.extend(o.findings);
                if o.block {
                    self.blocked = true;
                    return InspectOutcome::blocked(findings);
                }
                out_text.push_str(&o.emit_text);
            }
            let f = insp.finish();
            findings.extend(f.findings);
            if f.block {
                self.blocked = true;
                return InspectOutcome::blocked(findings);
            }
            out_text.push_str(&f.emit_text);
            carry = out_text;
        }
        InspectOutcome {
            emit_text: carry,
            findings,
            block: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Category;

    /// Holds back the last 3 chars and upper-cases.
    struct Holdback {
        buf: String,
    }
    impl ResponseInspector for Holdback {
        fn feed(&mut self, chunk: &str) -> InspectOutcome {
            self.buf.push_str(chunk);
            let n = self.buf.chars().count();
            if n <= 3 {
                return InspectOutcome::default();
            }
            let idx = self.buf.char_indices().nth(n - 3).unwrap().0;
            let out: String = self.buf.drain(..idx).collect();
            InspectOutcome::pass(out.to_uppercase())
        }
        fn finish(&mut self) -> InspectOutcome {
            InspectOutcome::pass(std::mem::take(&mut self.buf).to_uppercase())
        }
    }

    struct BlockOn(&'static str);
    impl ResponseInspector for BlockOn {
        fn feed(&mut self, chunk: &str) -> InspectOutcome {
            if chunk.contains(self.0) {
                InspectOutcome::blocked(vec![Finding::deterministic("t", "t", Category::Canary)])
            } else {
                InspectOutcome::pass(chunk)
            }
        }
        fn finish(&mut self) -> InspectOutcome {
            InspectOutcome::default()
        }
    }

    #[test]
    fn chain_holdback_and_finish() {
        let mut c = InspectorChain::new(vec![Box::new(Holdback { buf: String::new() })]);
        let mut out = String::new();
        for p in ["ab", "cd", "ef"] {
            out.push_str(&c.feed(p).emit_text);
        }
        out.push_str(&c.finish().emit_text);
        assert_eq!(out, "ABCDEF");
    }

    #[test]
    fn chain_blocks_across_boundary_after_holdback() {
        let mut c = InspectorChain::new(vec![
            Box::new(Holdback { buf: String::new() }),
            Box::new(BlockOn("SEC")),
        ]);
        assert!(!c.feed("xxs").block);
        let o = c.feed("ecret");
        // Holdback releases "XXSEC" -> blocked downstream
        assert!(o.block);
        assert!(c.is_blocked());
    }
}
