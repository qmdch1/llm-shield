//! The kill switch in the running binary: the halt board (persisted next
//! to the history database, restored before anything is served), the
//! `system.halted` / `system.resumed` events of its changes, its expiry
//! task, the wake-up of requests in flight when a block is applied, the
//! circuit breaker (`halt.auto`), and what `/admin/status` and `shield
//! doctor` show of it and of the autonomy budget (`halt.budget`, counted
//! in the proxy). The commands (`shield halt`, `shield resume`) are in
//! `admin_ops::halt`.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use shield_block::breaker::Breaker;
use shield_block::halt::{
    HaltBoard, HaltChange, HaltChangeKind, HaltOrigin, HaltRecord, RestoreOutcome, HALT_FILE,
    TOMBSTONE_RETENTION,
};
use shield_config::Config;
use shield_core::datetime;
use shield_core::{
    Action, EventKind, EventSink, HaltTarget, Principal, SecurityEvent, Severity, Source, Stage,
};
use tokio::sync::mpsc;

/// How often expired halts are removed (and reported) and a failed write
/// of the record is retried. Requests stop being refused at the expiry
/// time itself: the check compares the time.
const EXPIRY_TICK: Duration = Duration::from_secs(1);

/// The board: persisted as `halt-state.json` in the state files'
/// directory, sealed with a key derived from their base key
/// (`history.raw_encryption_key_file` when set, never created; else
/// `responses-state.key` there, created by the first write). With the
/// raw key set, a record still sealed with `responses-state.key` (written
/// before the raw key was configured) is read and sealed again. In memory
/// only with an in-memory history.
pub(crate) fn board(cfg: &Config, node: Option<String>) -> Arc<HaltBoard> {
    // IPv6 halts aggregate like blocks (the block list's default prefix).
    let mut b = HaltBoard::new()
        .with_node(node)
        .refuse_tokenless_egress(
            cfg.halt.egress_without_token == shield_config::EgressWithoutToken::Refuse,
        )
        .with_egress_warning(egress_warning(cfg))
        .with_agent_principals(&cfg.halt.agent_principals);
    if let Some(dir) = shield_proxy::halt_state_dir(cfg) {
        let (key, create, previous) = record_keys(cfg, &dir);
        b = b.with_store(dir.join(HALT_FILE), key, create);
        for p in previous {
            b = b.with_previous_key(p);
        }
    }
    Arc::new(b)
}

/// The halt record's base key file in `dir`, whether it may be created,
/// and the key files it may still be sealed with (see [`board`]).
fn record_keys(
    cfg: &Config,
    dir: &std::path::Path,
) -> (std::path::PathBuf, bool, Vec<std::path::PathBuf>) {
    let state_key = dir.join(shield_proxy::STATE_KEY_FILE);
    match &cfg.history.raw_encryption_key_file {
        Some(raw) => (raw.clone(), false, vec![state_key]),
        None => (state_key, true, Vec::new()),
    }
}

/// Egress connections that may carry no egress token: the egress listener
/// runs and does not require the token of a request in flight
/// (`egress.binding: any_active`, or `require_request_context: false`).
fn tokenless_egress(cfg: &Config) -> bool {
    cfg.listen.egress.is_some()
        && (cfg.egress.binding == shield_config::EgressBinding::AnyActive
            || !cfg.egress.require_request_context)
}

/// What a principal halt does not reach, said when one is engaged by hand
/// (the admin API's `warnings`) and by `shield doctor`: `None` when every
/// egress connection carries its request's token, or when
/// `halt.egress_without_token: refuse` stops the others.
fn egress_warning(cfg: &Config) -> Option<String> {
    (tokenless_egress(cfg)
        && cfg.halt.egress_without_token == shield_config::EgressWithoutToken::Allow)
        .then(|| {
            "a principal halt reaches egress connections by their request's egress token \
             (egress.binding: token); with egress.binding: any_active or \
             egress.require_request_context: false only a global halt is sure to stop this \
             principal's egress connections; set halt.egress_without_token: refuse to refuse \
             every connection without a token while a principal halt is in effect"
                .to_string()
        })
}

/// The circuit breaker (`halt.auto`) on `board`, naming clients like the
/// block list (so are the autonomy budget's halts). It is an event sink:
/// register it after the history.
pub(crate) fn breaker(
    cfg: &Config,
    board: &Arc<HaltBoard>,
    blocks: &Arc<shield_block::AutoBlock>,
) -> Arc<Breaker> {
    let a = &cfg.halt.auto;
    if a.enabled {
        tracing::info!(
            target: "shield::halt",
            threshold = a.threshold,
            window_s = a.window.0.as_secs(),
            duration_s = a.duration.0.as_secs(),
            "circuit breaker on: repeated critical agent findings halt a client's agent traffic"
        );
    }
    // The autonomy budget's halts name clients like the breaker's.
    board.name_automatic_halts(blocks);
    Arc::new(Breaker::new(a, board.clone(), blocks.clone()))
}

/// Restores the board's record: a halt survives a restart. A record that
/// cannot be read or verified halts everything (fail closed) until an
/// operator releases `global`; that returns the Critical event to publish.
pub(crate) fn restore(board: &HaltBoard) -> Option<SecurityEvent> {
    match board.restore() {
        RestoreOutcome::NoStore => {
            tracing::warn!(
                target: "shield::halt",
                "the history is in memory: halts are not persisted and end at a restart"
            );
            None
        }
        RestoreOutcome::Empty => None,
        RestoreOutcome::Restored { halts, failsafe }
        | RestoreOutcome::Rekeyed { halts, failsafe } => {
            if halts > 0 || failsafe {
                tracing::warn!(
                    target: "shield::halt",
                    halts,
                    failsafe,
                    "restored halts in effect (shield halt to list them)"
                );
            }
            if failsafe {
                // Still halted from an earlier damaged record: say so again.
                board
                    .get(&HaltTarget::Global)
                    .filter(|r| r.origin == HaltOrigin::Failsafe)
                    .map(|r| failsafe_event(&r, None))
            } else {
                None
            }
        }
        RestoreOutcome::Failsafe { reason, kept } => {
            let kept = kept.map(|p| p.display().to_string());
            board
                .get(&HaltTarget::Global)
                .map(|r| failsafe_event(&r, Some((reason, kept))))
        }
    }
}

fn failsafe_event(r: &HaltRecord, why: Option<(String, Option<String>)>) -> SecurityEvent {
    let reason = match why {
        Some((reason, Some(kept))) => format!(
            "{reason}; every request is refused until an operator releases the halt of global \
             (shield resume global --note ...); the refused record was kept as {kept}"
        ),
        Some((reason, None)) => format!(
            "{reason}; every request is refused until an operator releases the halt of global \
             (shield resume global --note ...)"
        ),
        None => format!(
            "fail-safe halt still in effect ({}): every request is refused until an operator \
             releases the halt of global",
            r.note.as_deref().unwrap_or("halt record damaged")
        ),
    };
    SecurityEvent::new(
        EventKind::Halted,
        Source::from_peer(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        Stage::Transport,
        Action::Allow,
    )
    .with_severity(Severity::Critical)
    .with_reason(reason)
}

/// Reports every change of the board: an event through `sinks` (history,
/// notifications, SIEM, log), in order, from one task. Of the changes
/// taken from a cluster peer, releases, changes of the global halt and
/// halts engaged longer ago than releases are remembered
/// ([`TOMBSTONE_RETENTION`]: one released since may be brought back by an
/// instance that missed the release) are published here too, marked as
/// taken from that peer (they lift or change what this instance enforces,
/// and their record must not depend on the peer); the others are logged
/// only, as the instance that made them published their event. An expiry
/// is published by the instance that engaged the halt (`node`), and on
/// every instance for the global halt. Publishes `startup` first (the
/// fail-safe event of [`restore`]), and starts the expiry task.
pub(crate) fn start(
    board: &Arc<HaltBoard>,
    sinks: Vec<Arc<dyn EventSink>>,
    node: Option<String>,
    startup: Option<SecurityEvent>,
) {
    // Unbounded: changes are bounded by the board (at most one per target
    // per call), and the sinks queue without waiting for the network.
    let (tx, mut rx) = mpsc::unbounded_channel::<SecurityEvent>();
    if let Some(ev) = startup {
        let _ = tx.send(ev);
    }
    board.add_hook(Arc::new(move |c: &HaltChange| {
        let now = datetime::unix_millis(datetime::UtcDateTime::now());
        if let Some(ev) = event_of(c, node.as_deref(), now) {
            let _ = tx.send(ev);
        }
    }));
    tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            for s in &sinks {
                s.publish(&ev).await;
            }
        }
    });
    let board = Arc::downgrade(board);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(EXPIRY_TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let Some(b) = board.upgrade() else { return };
            // Expiry writes the halt record: off the async workers.
            let _ = tokio::task::spawn_blocking(move || b.expire()).await;
        }
    });
}

/// Wakes the requests in flight when a block is applied (manual,
/// automatic or from a peer): those of the blocked principal end like
/// halted ones. Installed as the block list's apply hook.
pub(crate) fn wake_on_block(board: &Arc<HaltBoard>) -> shield_block::ApplyHook {
    let board = Arc::downgrade(board);
    Arc::new(move || {
        if let Some(b) = board.upgrade() {
            b.kick();
        }
    })
}

/// `shield doctor`: what the halt record holds, read without changing it
/// (the running Shield may hold newer changes; `shield halt` asks it).
pub(crate) fn doctor_checks(cfg: &Config) -> Vec<crate::doctor::Check> {
    let mut out = vec![doctor_check(cfg)];
    if let Some(warning) = egress_warning(cfg) {
        let automatic = cfg.halt.auto.enabled
            || (cfg.halt.budget.enabled()
                && cfg.halt.budget.action == shield_config::BudgetAction::Halt);
        out.push(crate::doctor::Check {
            name: "halt.egress".into(),
            status: crate::doctor::Status::Warn,
            message: if automatic {
                format!(
                    "{warning} (the halts of the circuit breaker and of the autonomy budget are \
                     principal halts too)"
                )
            } else {
                warning
            },
        });
    } else if tokenless_egress(cfg) {
        out.push(crate::doctor::Check {
            name: "halt.egress".into(),
            status: crate::doctor::Status::Info,
            message: "while a principal halt is in effect, egress connections without their \
                      request's egress token are refused (halt.egress_without_token: refuse)"
                .into(),
        });
    }
    let a = &cfg.halt.auto;
    if a.enabled {
        let lasts = if a.duration.0.is_zero() {
            "until released".to_string()
        } else {
            format!("for {}s", a.duration.0.as_secs())
        };
        out.push(crate::doctor::Check {
            name: "halt.auto".into(),
            status: crate::doctor::Status::Info,
            message: format!(
                "circuit breaker on: {} request(s) or response(s) of one client with critical \
                 agent findings within {}s halt its agent traffic {lasts} ({})",
                a.threshold,
                a.window.0.as_secs(),
                a.rules.join(", ")
            ),
        });
    }
    let b = &cfg.halt.budget;
    if b.enabled() {
        let cap = |n: u32, per: &str| (n > 0).then(|| format!("{n} per {per}"));
        let caps: Vec<String> = [
            cap(b.tool_calls_per_minute, "minute"),
            cap(b.tool_calls_per_day, "day"),
        ]
        .into_iter()
        .flatten()
        .collect();
        let then = match b.action {
            shield_config::BudgetAction::Alert => "an event".to_string(),
            shield_config::BudgetAction::Block => {
                "its agent requests wait (429) until the budget has room".to_string()
            }
            shield_config::BudgetAction::Halt if b.duration.0.is_zero() => {
                "its agent traffic is halted until released".to_string()
            }
            shield_config::BudgetAction::Halt => format!(
                "its agent traffic is halted for {}s",
                b.duration.0.as_secs()
            ),
        };
        out.push(crate::doctor::Check {
            name: "halt.budget".into(),
            status: crate::doctor::Status::Info,
            message: format!(
                "autonomy budget on: tool calls per client capped at {}; past it, {then}",
                caps.join(" and ")
            ),
        });
    }
    out
}

/// What engaged an automatic halt, by its actor: the circuit breaker or
/// the autonomy budget (`None`: neither).
pub(crate) fn auto_name(actor: &str) -> Option<&'static str> {
    match actor {
        shield_block::breaker::ACTOR => Some("circuit breaker"),
        shield_proxy::autonomy::ACTOR => Some("autonomy budget"),
        _ => None,
    }
}

/// `autonomy` of `/admin/status` and `/admin/metrics`: the circuit
/// breaker's and the autonomy budget's counters.
pub(crate) fn status_source(
    breaker: &Arc<Breaker>,
    live: &shield_proxy::LiveState,
) -> shield_admin::StatusSource {
    let (breaker, live) = (breaker.clone(), live.clone());
    Arc::new(move || {
        let b = breaker.stats();
        serde_json::json!({
            "circuit_breaker": {
                "enabled": b.enabled,
                "tracked": b.tracked,
                "halts": b.halts,
                "dropped": b.dropped,
            },
            "tool_budget": live.state().tool_budget_stats(),
        })
    })
}

fn doctor_check(cfg: &Config) -> crate::doctor::Check {
    use crate::doctor::{Check, Status};
    let checked = |status, message: String| Check {
        name: "halt".into(),
        status,
        message,
    };
    let Some(dir) = shield_proxy::halt_state_dir(cfg) else {
        return checked(
            Status::Info,
            "the history is in memory: halts are not kept across a restart".into(),
        );
    };
    let path = dir.join(HALT_FILE);
    let (key, create, previous) = record_keys(cfg, &dir);
    let now = datetime::unix_millis(datetime::UtcDateTime::now());
    match shield_block::halt::read_record_with(&path, &key, create, &previous, now) {
        Ok(None) => checked(Status::Ok, "no halt in effect".into()),
        Ok(Some(s)) if s.failsafe.is_some() => checked(
            Status::Fail,
            format!(
                "fail-safe halt in effect ({}): every request is refused until an operator \
                 runs: shield resume global --note \"<why>\"",
                s.failsafe
                    .and_then(|f| f.note)
                    .unwrap_or_else(|| "halt record damaged".into())
            ),
        ),
        Ok(Some(s)) if s.halts.is_empty() => checked(Status::Ok, "no halt in effect".into()),
        Ok(Some(s)) => {
            let list: Vec<String> = s
                .halts
                .iter()
                .map(|r| format!("{} ({})", r.target, r.scope))
                .collect();
            checked(
                Status::Warn,
                format!(
                    "{} halt(s) in effect: {}; list them with `shield halt`, release with \
                     `shield resume <target> --note \"<why>\"`",
                    list.len(),
                    list.join(", ")
                ),
            )
        }
        Err(e) => checked(
            Status::Fail,
            format!(
                "{} cannot be used ({e}): at the next start Shield refuses every request \
                 (fail-safe) until an operator runs: shield resume global --note \"<why>\"",
                path.display()
            ),
        ),
    }
}

/// The event of a change at `now_ms`, `None` when this instance does not
/// report it.
fn event_of(c: &HaltChange, node: Option<&str>, now_ms: i64) -> Option<SecurityEvent> {
    let r = &c.record;
    if let Some(peer) = &c.remote {
        tracing::warn!(
            target: "shield::halt",
            cluster_peer = %peer,
            target_name = %r.target,
            scope = %r.scope,
            change = kind_name(c.kind),
            "halt change taken from a cluster peer"
        );
        if c.kind != HaltChangeKind::Released
            && !r.target.is_global()
            && !engaged_long_ago(r, now_ms)
        {
            return None;
        }
    }
    if c.kind == HaltChangeKind::Expired
        && !r.target.is_global()
        && r.node.as_deref().is_some_and(|n| Some(n) != node)
    {
        return None;
    }
    let global = r.target.is_global();
    let (kind, severity) = match c.kind {
        HaltChangeKind::Engaged if global => (EventKind::Halted, Severity::Critical),
        HaltChangeKind::Engaged => (EventKind::Halted, Severity::High),
        _ if global => (EventKind::Resumed, Severity::High),
        _ => (EventKind::Resumed, Severity::Medium),
    };
    let scope = match r.scope {
        shield_core::HaltScope::All => "all requests",
        shield_core::HaltScope::Agents => "agent traffic",
    };
    let until = r
        .until()
        .map(|u| format!("until {}", datetime::format_rfc3339(u)))
        .unwrap_or_else(|| "until released".into());
    let by = match r.origin {
        HaltOrigin::Manual => format!("by {}", r.actor),
        HaltOrigin::Auto => match auto_name(&r.actor) {
            Some(n) => format!("automatically ({n})"),
            None => format!("automatically by {}", r.actor),
        },
        HaltOrigin::Failsafe => "by Shield (halt record damaged)".into(),
    };
    let on = r
        .node
        .as_deref()
        .map(|n| format!(" on {n}"))
        .unwrap_or_default();
    let mut reason = match (c.kind, &c.remote) {
        (HaltChangeKind::Engaged, None) => format!("{} halted ({scope}) {by}, {until}", r.target),
        (HaltChangeKind::Engaged, Some(peer)) if engaged_long_ago(r, now_ms) => format!(
            "{} halted ({scope}) {by}{on}, {until}; taken from cluster peer {peer}, engaged more \
             than {} days ago: if it was released since, an instance that missed the release \
             brought it back; release it again",
            r.target,
            TOMBSTONE_RETENTION.as_secs() / 86_400
        ),
        (HaltChangeKind::Engaged, Some(peer)) => format!(
            "{} halted ({scope}) {by}{on}, {until}; taken from cluster peer {peer}",
            r.target
        ),
        (HaltChangeKind::Released, None) => {
            format!("halt of {} ({scope}) released by {}", r.target, c.actor)
        }
        (HaltChangeKind::Released, Some(peer)) => format!(
            "halt of {} ({scope}, engaged {by}{on}) released on cluster peer {peer}",
            r.target
        ),
        (HaltChangeKind::Expired, _) => format!("halt of {} ({scope}) expired", r.target),
    };
    if let Some(n) = &c.note {
        reason.push_str(": ");
        reason.push_str(n);
    }
    if c.kind == HaltChangeKind::Engaged {
        if let Some(old) = &c.replaced {
            reason.push_str(&format!(" (replaces the halt of {})", old.scope));
        }
    }
    Some(
        SecurityEvent::new(kind, source_of(&r.target), Stage::Transport, Action::Allow)
            .with_severity(severity)
            .with_reason(reason),
    )
}

/// Whether `r` was engaged longer ago than releases are remembered.
fn engaged_long_ago(r: &HaltRecord, now_ms: i64) -> bool {
    let retention = i64::try_from(TOMBSTONE_RETENTION.as_millis()).unwrap_or(i64::MAX);
    now_ms.saturating_sub(r.since_ms) > retention
}

/// The event source naming the halted principal (the unspecified address
/// for the whole service), so the event is found by the usual filters.
fn source_of(t: &HaltTarget) -> Source {
    let unspecified = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    match t.principal() {
        Some(Principal::Ip(ip)) => Source::from_peer(*ip),
        Some(Principal::Key(k)) => {
            let mut s = Source::from_peer(unspecified);
            s.key_id = Some(k.clone());
            s
        }
        Some(Principal::User(u)) => {
            let mut s = Source::from_peer(unspecified);
            s.user_id = Some(u.clone());
            s
        }
        None => Source::from_peer(unspecified),
    }
}

fn kind_name(k: HaltChangeKind) -> &'static str {
    match k {
        HaltChangeKind::Engaged => "engaged",
        HaltChangeKind::Released => "released",
        HaltChangeKind::Expired => "expired",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shield_block::halt::Engage;
    use shield_core::HaltScope;

    /// A second after the halts of [`change`] were engaged.
    const NOW: i64 = 1_800_000_001_000;

    fn change(kind: HaltChangeKind, target: &str, remote: Option<&str>) -> HaltChange {
        HaltChange {
            kind,
            record: HaltRecord {
                target: target.parse().unwrap(),
                scope: HaltScope::All,
                since_ms: 1_800_000_000_000,
                until_ms: None,
                origin: HaltOrigin::Manual,
                actor: "alice".into(),
                note: Some("incident 12".into()),
                node: Some("shield-a".into()),
            },
            replaced: None,
            actor: "bob".into(),
            note: Some("all clear".into()),
            remote: remote.map(str::to_string),
        }
    }

    #[test]
    fn events_of_changes() {
        let ev = event_of(
            &change(HaltChangeKind::Engaged, "global", None),
            Some("shield-a"),
            NOW,
        )
        .unwrap();
        assert_eq!(ev.kind, EventKind::Halted);
        assert_eq!(ev.severity, Severity::Critical, "a global halt is critical");
        let text = ev.reason_text.unwrap();
        assert!(
            text.contains("global halted (all requests) by alice"),
            "{text}"
        );

        let ev = event_of(
            &change(HaltChangeKind::Engaged, "key:team-a", None),
            None,
            NOW,
        )
        .unwrap();
        assert_eq!(ev.severity, Severity::High);
        assert_eq!(ev.source.key_id.as_deref(), Some("team-a"));

        let ev = event_of(
            &change(HaltChangeKind::Released, "user:kim", None),
            None,
            NOW,
        )
        .unwrap();
        assert_eq!(ev.kind, EventKind::Resumed);
        assert_eq!(ev.source.user_id.as_deref(), Some("kim"));
        assert!(ev
            .reason_text
            .unwrap()
            .contains("released by bob: all clear"));

        let ev = event_of(
            &change(HaltChangeKind::Engaged, "ip:192.0.2.9", None),
            None,
            NOW,
        )
        .unwrap();
        assert_eq!(ev.source.client_ip.to_string(), "192.0.2.9");

        // Automatic halts are named by what engaged them.
        for (actor, by) in [
            (
                shield_block::breaker::ACTOR,
                "automatically (circuit breaker)",
            ),
            (
                shield_proxy::autonomy::ACTOR,
                "automatically (autonomy budget)",
            ),
            ("other", "automatically by other"),
        ] {
            let mut c = change(HaltChangeKind::Engaged, "key:team-a", None);
            c.record.origin = HaltOrigin::Auto;
            c.record.actor = actor.into();
            let text = event_of(&c, None, NOW).unwrap().reason_text.unwrap();
            assert!(
                text.contains(&format!("key:team-a halted (all requests) {by}")),
                "{text}"
            );
        }

        // Taken from a peer: a principal halt is that peer's to report; a
        // release, or a change of the global halt, is reported here too.
        assert!(event_of(
            &change(HaltChangeKind::Engaged, "key:team-a", Some("shield-b")),
            None,
            NOW
        )
        .is_none());
        let ev = event_of(
            &change(HaltChangeKind::Engaged, "global", Some("shield-b")),
            None,
            NOW,
        )
        .unwrap();
        assert_eq!(
            (ev.kind, ev.severity),
            (EventKind::Halted, Severity::Critical)
        );
        let text = ev.reason_text.unwrap();
        assert!(
            text.contains("global halted (all requests) by alice on shield-a")
                && text.contains("taken from cluster peer shield-b"),
            "{text}"
        );
        let mut c = change(HaltChangeKind::Released, "key:team-a", Some("shield-b"));
        c.actor = "peer:shield-b".into();
        c.note = None;
        let ev = event_of(&c, None, NOW).unwrap();
        assert_eq!(ev.kind, EventKind::Resumed);
        assert_eq!(ev.source.key_id.as_deref(), Some("team-a"));
        let text = ev.reason_text.unwrap();
        assert!(
            text.contains(
                "halt of key:team-a (all requests, engaged by alice on shield-a) released on \
                 cluster peer shield-b"
            ),
            "{text}"
        );
        // An expiry is reported where the halt was engaged, and everywhere
        // for the global halt.
        assert!(event_of(
            &change(HaltChangeKind::Expired, "key:team-a", None),
            Some("shield-b"),
            NOW
        )
        .is_none());
        assert!(event_of(
            &change(HaltChangeKind::Expired, "key:team-a", None),
            Some("shield-a"),
            NOW
        )
        .is_some());
        assert!(event_of(
            &change(HaltChangeKind::Expired, "global", None),
            Some("shield-b"),
            NOW
        )
        .is_some());

        // A halt taken from a peer and engaged longer ago than releases
        // are remembered is reported: it may have been released meanwhile.
        let c = change(HaltChangeKind::Engaged, "key:team-a", Some("shield-b"));
        let later = c.record.since_ms + TOMBSTONE_RETENTION.as_millis() as i64 + 1;
        let text = event_of(&c, None, later).unwrap().reason_text.unwrap();
        assert!(text.contains("more than 30 days ago"), "{text}");
    }

    fn config(yaml: &str) -> Config {
        Config::from_yaml_str_with(
            &format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: \
                 secret }} ] }}\nhistory: {{ url: 'sqlite::memory:' }}\n{yaml}"
            ),
            |_| None,
        )
        .unwrap()
    }

    /// Principal halts and egress connections without a token: a warning
    /// (doctor, and the admin API through the board) unless every
    /// connection carries one or `halt.egress_without_token: refuse`.
    #[test]
    fn egress_connections_without_a_token_are_reported() {
        let check = |yaml: &str| {
            doctor_checks(&config(yaml))
                .into_iter()
                .find(|c| c.name == "halt.egress")
        };
        assert!(check("").is_none(), "no egress listener");
        let listen = "listen: { egress: '127.0.0.1:3128' }\n";
        let c = check(listen).expect("any_active is the default");
        assert_eq!(c.status, crate::doctor::Status::Warn, "{}", c.message);
        assert!(c.message.contains("egress.binding: token"), "{}", c.message);
        assert!(!c.message.contains("circuit breaker"), "{}", c.message);
        let c = check(&format!("{listen}halt: {{ auto: {{ enabled: true }} }}\n")).unwrap();
        assert!(c.message.contains("circuit breaker"), "{}", c.message);
        assert!(check(&format!("{listen}egress: {{ binding: token }}\n")).is_none());
        let c = check(&format!(
            "{listen}egress: {{ binding: token, require_request_context: false }}\n"
        ))
        .unwrap();
        assert_eq!(c.status, crate::doctor::Status::Warn);
        let c = check(&format!(
            "{listen}halt: {{ egress_without_token: refuse }}\n"
        ))
        .unwrap();
        assert_eq!(c.status, crate::doctor::Status::Info, "{}", c.message);

        // The board says it when a principal halt is engaged.
        let b = board(&config(listen), None);
        assert!(b.egress_warning().is_some());
        let b = board(
            &config(&format!(
                "{listen}halt: {{ egress_without_token: refuse }}\n"
            )),
            None,
        );
        assert!(b.egress_warning().is_none());
        b.engage(Engage {
            target: "key:team-a".parse().unwrap(),
            scope: HaltScope::Agents,
            until: None,
            origin: HaltOrigin::Manual,
            actor: "alice".into(),
            note: None,
        })
        .unwrap();
        use shield_core::HaltSwitch;
        assert!(b.egress_without_token().is_some());
    }

    #[tokio::test]
    async fn a_damaged_record_publishes_a_critical_event() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config::from_yaml_str_with(
            &format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: secret }} ] }}\n\
                 history: {{ url: 'sqlite://{}' }}\n",
                dir.path().join("h.db").display()
            ),
            |_| None,
        )
        .unwrap();
        let b = board(&cfg, Some("shield-a".into()));
        assert!(restore(&b).is_none(), "first start");
        b.engage(Engage {
            target: HaltTarget::Global,
            scope: HaltScope::Agents,
            until: None,
            origin: HaltOrigin::Manual,
            actor: "alice".into(),
            note: None,
        })
        .unwrap();
        assert!(dir.path().join(HALT_FILE).exists());
        assert!(dir.path().join(shield_proxy::STATE_KEY_FILE).exists());
        let restarted = board(&cfg, Some("shield-a".into()));
        assert!(restore(&restarted).is_none());
        assert!(
            restarted.get(&HaltTarget::Global).is_some(),
            "survives a restart"
        );

        std::fs::write(dir.path().join(HALT_FILE), "{\"version\":1}").unwrap();
        let damaged = board(&cfg, Some("shield-a".into()));
        let ev = restore(&damaged).expect("an event");
        assert_eq!(ev.kind, EventKind::Halted);
        assert_eq!(ev.severity, Severity::Critical);
        assert!(ev.reason_text.unwrap().contains("shield resume global"));
        let g = damaged.get(&HaltTarget::Global).unwrap();
        assert_eq!((g.origin, g.scope), (HaltOrigin::Failsafe, HaltScope::All));
        // Still halted after another restart, with the event again.
        let again = board(&cfg, Some("shield-a".into()));
        assert!(restore(&again).is_some());
        assert_eq!(
            again.get(&HaltTarget::Global).map(|r| r.origin),
            Some(HaltOrigin::Failsafe)
        );
        let c = doctor_check(&cfg);
        assert_eq!(c.status, crate::doctor::Status::Fail, "{}", c.message);
        assert!(c.message.contains("fail-safe"), "{}", c.message);

        // Released: doctor sees no halt; a damaged file is reported.
        again.release(&HaltTarget::Global, "alice", None).unwrap();
        let c = doctor_check(&cfg);
        assert_eq!(c.status, crate::doctor::Status::Ok, "{}", c.message);
        again
            .engage(Engage {
                target: "key:team-a".parse().unwrap(),
                scope: HaltScope::Agents,
                until: None,
                origin: HaltOrigin::Manual,
                actor: "alice".into(),
                note: None,
            })
            .unwrap();
        let c = doctor_check(&cfg);
        assert_eq!(c.status, crate::doctor::Status::Warn, "{}", c.message);
        assert!(c.message.contains("key:team-a (agents)"), "{}", c.message);
        std::fs::write(dir.path().join(HALT_FILE), "garbage").unwrap();
        let c = doctor_check(&cfg);
        assert_eq!(c.status, crate::doctor::Status::Fail, "{}", c.message);
        assert!(c.message.contains("at the next start"), "{}", c.message);
    }
}
