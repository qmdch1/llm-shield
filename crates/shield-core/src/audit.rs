//! Admin audit trail extension point: one record per admin API request.
//!
//! The admin API writes every request to the history store
//! (`admin_access_log`). An [`AdminAuditSink`] receives the same facts as
//! they happen, so they can also leave the machine (syslog / SIEM): an
//! administrator must not be able to erase the only copy of the record of
//! their own actions.

use std::net::IpAddr;

use crate::datetime::UtcDateTime;

/// Outcome of an admin API request, for the audit trail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdminAuditOutcome {
    /// Authenticated and authorised; the handler ran (see `status`).
    Allowed,
    /// Authenticated, but the token's role or address does not allow the
    /// request (403).
    Denied,
    /// No valid token (401), or the client is locked out (429).
    Unauthenticated,
    /// Refused before authentication: browser request, `Host` not
    /// accepted, address not in `admin.allowed_ips` (403).
    Rejected,
}

impl AdminAuditOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            AdminAuditOutcome::Allowed => "allowed",
            AdminAuditOutcome::Denied => "denied",
            AdminAuditOutcome::Unauthenticated => "unauthenticated",
            AdminAuditOutcome::Rejected => "rejected",
        }
    }
}

/// One admin API request: who, when, from where, what, with what result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminAuditRecord {
    pub ts: UtcDateTime,
    /// Token id (`admin.tokens[].id`, `env` for `SHIELD_ADMIN_TOKEN`);
    /// `None` when the request was not authenticated.
    pub admin_id: Option<String>,
    /// Role of the token (`admin` / `operator` / `auditor`), when
    /// authenticated.
    pub role: Option<&'static str>,
    /// TCP peer of the request.
    pub peer: IpAddr,
    /// HTTP method (`GET`, `POST`, ...).
    pub method: String,
    /// Request path (`/admin/blocks/ip:203.0.113.7/release`).
    pub endpoint: String,
    /// Query string without the leading `?` (empty when there is none).
    /// Never contains a token: the admin API takes none in the URL.
    pub query: String,
    /// HTTP status of the response.
    pub status: u16,
    pub outcome: AdminAuditOutcome,
}

/// Receives every [`AdminAuditRecord`]. Called inline by the admin API
/// after the response is ready: implementations must only enqueue (never
/// block, never do network I/O on the calling task).
pub trait AdminAuditSink: Send + Sync {
    fn record(&self, record: &AdminAuditRecord);
}
