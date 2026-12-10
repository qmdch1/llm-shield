//! Access records: one per API request that reached the proxy, written
//! when the request is finished (for a stream: when the stream ends).
//!
//! Security events only exist for requests that something was found in. An
//! access record exists for every request, also the ones that were simply
//! allowed: who (key, user), when, from which address, which route and
//! model, with what result. It holds metadata only, never the prompt or
//! the response.
//!
//! A [`RequestRecorder`] also takes the raw body of a request that is
//! about to produce a security event, for recorders that keep such
//! evidence (the history store with `history.store_raw`, encrypted).

use uuid::Uuid;

use crate::datetime::UtcDateTime;
use crate::types::Source;

/// What Shield did with a request, for the access record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccessVerdict {
    /// Forwarded; nothing was found.
    Allow,
    /// Forwarded; something was recorded (alert only, or shadow mode).
    Alert,
    /// Forwarded or answered with content masked or rewritten.
    Redact,
    /// Refused by a security decision (detection, DLP, block list), or the
    /// response was withheld.
    Block,
    /// Refused for another reason (authentication, limits, validation), or
    /// the upstream failed.
    Error,
}

impl AccessVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            AccessVerdict::Allow => "allow",
            AccessVerdict::Alert => "alert",
            AccessVerdict::Redact => "redact",
            AccessVerdict::Block => "block",
            AccessVerdict::Error => "error",
        }
    }
}

/// One finished request (metadata only).
#[derive(Debug, Clone, PartialEq)]
pub struct AccessRecord {
    pub request_id: Uuid,
    /// When the request arrived.
    pub ts: UtcDateTime,
    /// Who sent it: addresses, API key id, end-user id.
    pub source: Source,
    /// HTTP method.
    pub method: String,
    /// Request path, without the query string.
    pub path: String,
    /// Model named by the request, when there is one.
    pub model: Option<String>,
    /// HTTP status sent to the client.
    pub status: u16,
    pub verdict: AccessVerdict,
    /// The response was streamed.
    pub stream: bool,
    /// Tokens as reported by the upstream (`usage`), else Shield's
    /// estimate; `None` when the request never reached the model.
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    /// Arrival to the end of the response, in milliseconds.
    pub latency_ms: u64,
}

/// Receives every [`AccessRecord`] and the raw bodies of requests that
/// produce security events. Called on the request path: implementations
/// only enqueue (never block, never do I/O on the calling task).
pub trait RequestRecorder: Send + Sync {
    /// A request finished.
    fn record(&self, record: &AccessRecord);

    /// This recorder keeps raw request bodies ([`Self::store_raw`] is not
    /// a no-op). Lets the proxy skip the work when nobody wants them.
    fn stores_raw(&self) -> bool {
        false
    }

    /// The raw body of a request that is about to produce a security
    /// event, called before the event is published so the stored event
    /// can refer to it. The body is what the client sent, so it can hold
    /// personal data and attack text: keep it encrypted or not at all.
    fn store_raw(&self, _request_id: Uuid, _body: &[u8]) {}
}
