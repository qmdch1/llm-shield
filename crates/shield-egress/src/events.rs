//! Deny events and flood aggregation: the first denial for a destination and
//! reason is published immediately; repeats inside the window are counted
//! and published as one summary event when the window closes.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use uuid::Uuid;

use shield_core::{
    Action, ActiveRequest, Category, EventKind, Finding, SecurityEvent, Severity, Source, Stage,
};

/// Distinct keys tracked at once; beyond this, events are not aggregated.
const MAX_KEYS: usize = 10_000;

/// Candidate request ids listed in one event at most.
const MAX_CANDIDATES: usize = 16;

/// Why a connection was refused or closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    Unsolicited,
    MissingToken,
    UnknownToken,
    InvalidHost,
    NotAllowlisted,
    PrivateAddress,
    LabelTooLong,
    EncodedLabel,
    SniMismatch,
    NonTls,
    MalformedHello,
    HostMismatch,
    UploadCap,
    TotalCap,
    TooManyConnections,
    /// The attributed request already holds `max_tunnels_per_request`.
    RequestTunnelCap,
    /// The attributed request used up `max_upload_bytes_per_request`.
    RequestUploadCap,
    /// The service, or the principal of the attributed request, is halted
    /// (kill switch): no new connection, and open ones are closed.
    Halted,
}

impl Reason {
    pub fn code(self) -> &'static str {
        match self {
            Reason::Unsolicited => "unsolicited_egress",
            Reason::MissingToken => "missing_request_token",
            Reason::UnknownToken => "unknown_request_token",
            Reason::InvalidHost => "invalid_host",
            Reason::NotAllowlisted => "not_allowlisted",
            Reason::PrivateAddress => "private_address",
            Reason::LabelTooLong => "dns_label_too_long",
            Reason::EncodedLabel => "dns_label_encoded",
            Reason::SniMismatch => "sni_mismatch",
            Reason::NonTls => "non_tls_tunnel",
            Reason::MalformedHello => "malformed_client_hello",
            Reason::HostMismatch => "host_header_mismatch",
            Reason::UploadCap => "upload_cap",
            Reason::TotalCap => "total_cap",
            Reason::TooManyConnections => "max_tunnels",
            Reason::RequestTunnelCap => "request_tunnel_cap",
            Reason::RequestUploadCap => "request_upload_cap",
            Reason::Halted => "halted",
        }
    }

    pub fn severity(self) -> Severity {
        match self {
            Reason::Unsolicited => Severity::Critical,
            Reason::MalformedHello | Reason::TotalCap | Reason::TooManyConnections => {
                Severity::Medium
            }
            _ => Severity::High,
        }
    }

    /// HTTP status when the denial happens before the tunnel is established.
    pub fn status(self) -> u16 {
        match self {
            Reason::MissingToken => 407,
            Reason::UploadCap | Reason::TotalCap | Reason::RequestUploadCap => 413,
            Reason::RequestTunnelCap => 429,
            Reason::TooManyConnections => 503,
            _ => 403,
        }
    }
}

/// `candidate_requests=[id, ...]` (bounded), or empty.
pub fn candidates_text(candidates: &[Uuid]) -> String {
    if candidates.is_empty() {
        return String::new();
    }
    let mut s = candidates
        .iter()
        .take(MAX_CANDIDATES)
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(",");
    if candidates.len() > MAX_CANDIDATES {
        s.push_str(&format!(",+{} more", candidates.len() - MAX_CANDIDATES));
    }
    format!("candidate_requests=[{s}]")
}

/// Builds the event for a denial. `target` is `host:port` (sanitized).
/// `candidates` are the in-flight requests that could have authorized the
/// connection (all of them under `any_active`); they go into the reason
/// text so an operator can tell which users' requests were open.
pub fn deny_event(
    peer: IpAddr,
    target: &str,
    reason: Reason,
    detail: &str,
    bound: Option<&ActiveRequest>,
    candidates: &[Uuid],
) -> SecurityEvent {
    let evidence = if detail.is_empty() {
        format!("{target} {}", reason.code())
    } else {
        format!("{target} {} ({detail})", reason.code())
    };
    let finding = Finding::deterministic(
        "egress",
        format!("egress.{}", reason.code()),
        Category::EgressViolation,
    )
    .with_stage(Stage::Egress)
    .with_evidence(&evidence);
    let mut ev = SecurityEvent::new(
        EventKind::EgressBlocked,
        Source::from_peer(peer),
        Stage::Egress,
        Action::Block {
            reason: reason.code().to_string(),
        },
    )
    .with_findings(vec![finding])
    .with_severity(reason.severity())
    .with_reason(match candidates_text(candidates) {
        c if c.is_empty() => format!("egress denied: {evidence}"),
        c => format!("egress denied: {evidence}; {c}"),
    });
    if let Some(r) = bound {
        ev = ev
            .with_request(r.request_id, r.path.clone())
            .with_model(r.model.clone());
    }
    ev
}

struct Slot {
    first: Instant,
    suppressed: u64,
    template: SecurityEvent,
}

pub struct Aggregator {
    window: Duration,
    slots: Mutex<HashMap<(String, Reason), Slot>>,
}

impl Aggregator {
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            slots: Mutex::new(HashMap::new()),
        }
    }

    pub fn window(&self) -> Duration {
        self.window
    }

    /// Returns the events to publish now for this occurrence.
    pub fn record(&self, key: String, reason: Reason, ev: SecurityEvent) -> Vec<SecurityEvent> {
        let now = Instant::now();
        let Ok(mut slots) = self.slots.lock() else {
            return vec![ev];
        };
        let mut out = Vec::new();
        let k = (key, reason);
        let full = slots.len() >= MAX_KEYS;
        match slots.get_mut(&k) {
            Some(slot) if now.duration_since(slot.first) < self.window => {
                slot.suppressed += 1;
                return out;
            }
            Some(slot) => {
                if slot.suppressed > 0 {
                    out.push(self.summary(slot));
                }
                *slot = Slot {
                    first: now,
                    suppressed: 0,
                    template: ev.clone(),
                };
            }
            None if !full => {
                slots.insert(
                    k,
                    Slot {
                        first: now,
                        suppressed: 0,
                        template: ev.clone(),
                    },
                );
            }
            None => {}
        }
        out.push(ev);
        out
    }

    /// Summary events for windows that have closed; forgets those slots.
    pub fn flush(&self) -> Vec<SecurityEvent> {
        let now = Instant::now();
        let Ok(mut slots) = self.slots.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        slots.retain(|_, slot| {
            if now.duration_since(slot.first) < self.window {
                return true;
            }
            if slot.suppressed > 0 {
                out.push(self.summary(slot));
            }
            false
        });
        out
    }

    fn summary(&self, slot: &Slot) -> SecurityEvent {
        let mut ev = slot.template.clone();
        ev.id = uuid::Uuid::now_v7();
        ev.ts = shield_core::datetime::UtcDateTime::now();
        let base = ev.reason_text.take().unwrap_or_default();
        ev.reason_text = Some(format!(
            "{base}; repeated {} more time(s) within {}s",
            slot.suppressed,
            self.window.as_secs().max(1)
        ));
        ev
    }
}
