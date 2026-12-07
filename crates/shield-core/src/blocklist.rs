//! Block list / auto-block extension point.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::datetime::UtcDateTime;
use crate::types::{Finding, Principal, Source, Stage};

/// An active block on a principal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlockInfo {
    pub target: Principal,
    /// Escalation level (1 = first block).
    pub level: u8,
    /// `None` = indefinite (manual release required).
    #[serde(default, with = "crate::datetime::serde_rfc3339::option")]
    pub until: Option<UtcDateTime>,
    /// Violations within the window, including this one.
    pub strike_count: u32,
}

/// A policy violation that may count as a strike.
#[derive(Debug, Clone)]
pub struct Violation {
    pub request_id: Option<Uuid>,
    pub source: Source,
    pub stage: Stage,
    pub findings: Vec<Finding>,
    /// False when the request was not actually blocked (shadow mode).
    pub enforced: bool,
}

/// Decides whether a source is blocked and records violations.
///
/// The implementation owns all auto-block rules (instant triggers,
/// identity priority, `never_block_ip`, escalation, stages exempt from
/// auto-block). The proxy only reports what happened.
#[async_trait]
pub trait BlockList: Send + Sync {
    /// Called before anything else (with only IP data) and again after
    /// authentication (with `key_id` / `user_id` filled in).
    async fn is_blocked(&self, source: &Source) -> Option<BlockInfo>;

    /// Records a violation. Returns the block that was applied as a
    /// consequence, if any; the proxy then publishes `principal.quarantined`.
    async fn record_violation(&self, violation: &Violation) -> Option<BlockInfo>;

    /// Called on every failed API-key authentication (brute-force detection).
    async fn record_auth_failure(&self, _source: &Source) -> Option<BlockInfo> {
        None
    }
}

/// Default: nothing is ever blocked.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopBlockList;

#[async_trait]
impl BlockList for NoopBlockList {
    async fn is_blocked(&self, _source: &Source) -> Option<BlockInfo> {
        None
    }

    async fn record_violation(&self, _violation: &Violation) -> Option<BlockInfo> {
        None
    }
}
