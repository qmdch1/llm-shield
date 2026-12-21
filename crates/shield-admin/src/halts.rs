//! Kill switch routes: `GET /admin/halts`, `POST /admin/halts` (engage),
//! `DELETE /admin/halts/{target}` and `POST /admin/halts/{target}/release`
//! (release). Roles in [`crate::rbac::PERMISSIONS`]: reading is
//! `auditor`, engaging and releasing `operator`, like blocks and their
//! release: the operator on duty must be able to undo a mistaken halt at
//! once, and every call is in the admin audit trail.
//!
//! The routes change the halt state only. The `system.halted` /
//! `system.resumed` events (history, notifications, SIEM) are published by
//! the hook the binary installs on the board, so a halt engaged here, by
//! the circuit breaker, by its expiry or by a peer is reported the same
//! way, once.

use std::sync::Arc;

use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use shield_block::halt::{Engage, HaltBoard, HaltError, HaltOrigin, HaltRecord, HaltStats};
use shield_core::datetime::{self, Rfc3339, SignedDuration, UtcDateTime};
use shield_core::{HaltScope, HaltTarget};

use crate::{check_note, AdminId, AdminState, ApiError, ApiResult, AuditUnavailable};

/// Longest halt with an explicit duration (10 years, like blocks).
const MAX_HALT_SECS: u64 = 10 * 365 * 24 * 3600;

/// A halt as the API shows it.
pub fn record_json(r: &HaltRecord) -> Value {
    json!({
        "target": r.target.to_string(),
        "scope": r.scope,
        "origin": r.origin.as_str(),
        "since": r.since().map(Rfc3339),
        "until": r.until().map(Rfc3339),
        "actor": r.actor,
        "note": r.note,
        "node": r.node,
    })
}

/// The `halt` part of `/admin/status` and `/admin/metrics`.
pub fn stats_json(s: &HaltStats) -> Value {
    json!({
        "global": s.global,
        "global_all": u8::from(s.global == Some(HaltScope::All)),
        "global_agents": u8::from(s.global == Some(HaltScope::Agents)),
        "failsafe": s.failsafe,
        "principals_all": s.principals_all,
        "principals_agents": s.principals_agents,
        "refused": {
            "global_all": s.refused_global_all,
            "global_agents": s.refused_global_agents,
            "principal_all": s.refused_principal_all,
            "principal_agents": s.refused_principal_agents,
        },
        "persistence": s.persistence,
        "not_kept": {
            "full": s.not_kept_full,
            "invalid": s.not_kept_invalid,
            "unreadable": s.not_kept_unreadable,
        },
        "evicted": s.evicted,
        "record": {
            "writes": s.writes,
            "write_failures": s.write_failures,
        },
    })
}

fn board(st: &AdminState) -> Result<&Arc<HaltBoard>, ApiError> {
    st.halts
        .as_ref()
        .ok_or(ApiError::Unavailable("the kill switch is not running"))
}

/// `GET /admin/halts`: the halts in effect and the counters.
pub(crate) async fn list(State(st): State<AdminState>) -> ApiResult {
    let b = board(&st)?;
    let items: Vec<Value> = b.list().iter().map(record_json).collect();
    Ok(Json(
        json!({ "items": items, "stats": stats_json(&b.stats()) }),
    ))
}

/// Body of `POST /admin/halts`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateHalt {
    /// `global`, `key:<id>`, `user:<id>` or `ip:<addr>`.
    target: String,
    /// `all` (every request) or `agents` (agent traffic only).
    scope: HaltScope,
    /// Duration in seconds; omit (and omit `until`) for a halt that lasts
    /// until released.
    duration_secs: Option<u64>,
    /// Absolute end (RFC 3339), alternative to `duration_secs`.
    #[serde(default, with = "shield_core::datetime::serde_rfc3339::option")]
    until: Option<UtcDateTime>,
    note: Option<String>,
}

/// `POST /admin/halts`: engages a halt (replaces the target's halt in
/// effect, also to lower its scope). 201 with the halt.
///
/// While the admin audit log cannot be written ([`AuditUnavailable`]) the
/// halt must cover at least what the target's halt in effect covers (a
/// scope at least as wide, an end no earlier); anything else is refused
/// (503) like every other change without its audit row.
pub(crate) async fn create(
    State(st): State<AdminState>,
    Extension(admin): Extension<AdminId>,
    audit: Option<Extension<AuditUnavailable>>,
    Json(b): Json<CreateHalt>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let board = board(&st)?;
    let target: HaltTarget = b.target.parse().map_err(ApiError::BadRequest)?;
    let note = check_note(b.note)?;
    let now = UtcDateTime::now();
    let until = match (b.duration_secs, b.until) {
        (Some(_), Some(_)) => {
            return Err(ApiError::BadRequest(
                "give either duration_secs or until, not both".into(),
            ))
        }
        (Some(0), None) => return Err(ApiError::BadRequest("duration_secs must be > 0".into())),
        (Some(s), None) if s > MAX_HALT_SECS => {
            return Err(ApiError::BadRequest(format!(
                "duration_secs must be <= {MAX_HALT_SECS} (omit it for a halt until released)"
            )))
        }
        (Some(s), None) => Some(datetime::saturating_add(
            now,
            SignedDuration::seconds(s as i64),
        )),
        (None, Some(u)) if u <= now => {
            return Err(ApiError::BadRequest("until must be in the future".into()))
        }
        (None, Some(u)) => Some(u),
        (None, None) => None,
    };
    let req = Engage {
        target,
        scope: b.scope,
        until,
        origin: HaltOrigin::Manual,
        actor: admin.0.clone(),
        note,
    };
    let audited = audit.is_none();
    // Engaging writes the halt record: off the async workers.
    let b = board.clone();
    let r = tokio::task::spawn_blocking(move || {
        if audited {
            b.engage(req)
        } else {
            b.engage_unless_weaker(req)
        }
    })
    .await
    .map_err(|_| ApiError::Internal)?
    .map_err(|e: HaltError| match e {
        HaltError::Weaker => ApiError::Unavailable(
            "admin audit log unavailable; only a halt at least as strict as the one in effect \
             (scope as wide, ending no earlier) can be engaged",
        ),
        e => ApiError::BadRequest(e.to_string()),
    })?;
    let mut doc = record_json(&r.record);
    doc["replaced"] = r.replaced.as_ref().map_or(Value::Null, record_json);
    doc["persistence"] = json!(r.persistence);
    if !audited {
        doc["audit_logged"] = json!(false);
    }
    // What this halt does not reach (set by the binary from the egress
    // settings).
    if !r.record.target.is_global() {
        if let Some(w) = board.egress_warning() {
            doc["warnings"] = json!([w]);
        }
    }
    Ok((StatusCode::CREATED, Json(doc)))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReleaseHalt {
    note: Option<String>,
}

/// `POST /admin/halts/{target}/release` and `DELETE /admin/halts/{target}`:
/// releases the halt of `target`. 404 when nothing is halted there. On an
/// instance halted fail-safe, `global` releases the fail-safe halt only;
/// a global halt an operator engaged stays (`still_halted`, `warnings`)
/// until released again.
pub(crate) async fn release(
    State(st): State<AdminState>,
    Extension(admin): Extension<AdminId>,
    Path(target): Path<String>,
    body: Option<Json<ReleaseHalt>>,
) -> ApiResult {
    let board = board(&st)?;
    let note = check_note(body.and_then(|b| b.0.note))?;
    let target: HaltTarget = target.parse().map_err(ApiError::BadRequest)?;
    // Releasing writes the halt record: off the async workers.
    let (b, t, actor) = (board.clone(), target.clone(), admin.0.clone());
    let r = tokio::task::spawn_blocking(move || b.release(&t, &actor, note))
        .await
        .map_err(|_| ApiError::Internal)?
        .ok_or(ApiError::NotFound)?;
    let released: Vec<Value> = r.records.iter().map(record_json).collect();
    let mut doc = json!({
        "released": board.canonical(&target).to_string(),
        "records": released,
        "persistence": r.persistence,
    });
    let failsafe = r.records.iter().any(|x| x.origin == HaltOrigin::Failsafe);
    if failsafe {
        if let Some(g) = board.get(&HaltTarget::Global) {
            doc["still_halted"] = record_json(&g);
            doc["warnings"] = json!([format!(
                "the fail-safe halt is released; the global halt engaged by {} (scope {}) is \
                 still in effect: release global again to lift it",
                g.actor,
                g.scope.as_str()
            )]);
        }
    }
    Ok(Json(doc))
}
