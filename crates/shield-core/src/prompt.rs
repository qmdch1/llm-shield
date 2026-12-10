//! Request-side data inspection extension point (prompt DLP).
//!
//! A [`PromptInspector`] finds data in *request* text that must not reach
//! the model as it is: personal data, credentials, operator keywords. It is
//! not attack detection, so it is separate from [`crate::Detector`]: its
//! matches never count as block-list strikes or towards the risk score,
//! and a blocked request tells the client which kind of data was found.
//!
//! The inspector only finds; the proxy decides which messages are judged
//! (`inbound.dlp.roles`, `scope`), blocks or records, and rewrites the
//! forwarded request for [`PromptAction::Redact`] matches.

use std::ops::Range;

use crate::types::Finding;

/// What the configuration asks for one match, mildest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PromptAction {
    /// Record only.
    Alert,
    /// Forward the request with the value replaced.
    Redact,
    /// Refuse the request.
    Block,
}

impl PromptAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            PromptAction::Alert => "alert",
            PromptAction::Redact => "redact",
            PromptAction::Block => "block",
        }
    }
}

/// One piece of sensitive data found in request text.
#[derive(Debug, Clone, PartialEq)]
pub struct PromptMatch {
    /// Byte range of the value in the scanned text (on char boundaries).
    pub span: Range<usize>,
    /// Kind key for client messages and statistics: a PII kind (`rrn`,
    /// `card`, `phone`, ...), `secret`, or `keyword`.
    pub kind: String,
    pub action: PromptAction,
    /// Text that replaces the value under [`PromptAction::Redact`] (a
    /// masked form such as `900101-1******`). Never the value itself.
    pub replacement: String,
    /// Finding for the security event. Its evidence is masked: it must
    /// never contain the value.
    pub finding: Finding,
}

/// Finds sensitive data in request text. Implementations are pure: the
/// same text always gives the same matches (no per-request state).
pub trait PromptInspector: Send + Sync {
    /// Stable id, e.g. `"dlp.prompt"`.
    fn id(&self) -> &'static str;

    /// Every match in `text`, ascending by start, without overlaps.
    /// CPU-bound: callers run it off the async runtime for large texts.
    fn scan(&self, text: &str) -> Vec<PromptMatch>;
}
