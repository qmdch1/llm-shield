//! `GET /admin/metrics` in the Prometheus text exposition format 0.0.4.
//!
//! Hand-written from the same JSON document the endpoint returns by
//! default, so both formats always carry the same numbers. Every metric
//! has a `# HELP` and a `# TYPE` line, a `shield_` name with its unit
//! (`_total` for counters, `_seconds`, `_timestamp_seconds`), and a fixed
//! label set; label values are escaped as the format requires (`\\`,
//! `\"`, `\n`).
//!
//! Format selection ([`wants_prometheus`]): `?format=prometheus` or
//! `?format=json` decide; otherwise the `Accept` header does: Prometheus
//! text when `text/plain` or `application/openmetrics-text` is accepted
//! with a higher quality than `application/json` (Prometheus' own scrape
//! header qualifies). Wildcards and a missing header give JSON, the
//! default.

use std::fmt::Write as _;

use serde_json::Value;

/// `Content-Type` of the text format.
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// How a metric family is read from the JSON document.
enum Sample {
    /// A number (or boolean, as 0/1) at a JSON pointer.
    Number(&'static str),
    /// One sample per entry of the object at the pointer, labelled with
    /// the entry's key; `known` entries are always present (0 if absent).
    ByKey {
        pointer: &'static str,
        label: &'static str,
        known: &'static [&'static str],
    },
    /// 1 for the string value at the pointer, 0 for the other `known`
    /// values (an info-style gauge).
    Enum {
        pointer: &'static str,
        label: &'static str,
        known: &'static [&'static str],
    },
    /// One sample per element of the array at `pointer`, labelled with its
    /// `id` field, valued by its `field` (a number, or an RFC 3339 time as
    /// Unix seconds, 0 when null).
    PerItem {
        pointer: &'static str,
        id: &'static str,
        label: &'static str,
        field: &'static str,
    },
    /// Fixed-label samples: `(label value, pointer)`.
    Labelled {
        label: &'static str,
        samples: &'static [(&'static str, &'static str)],
    },
}

struct Family {
    name: &'static str,
    kind: &'static str,
    help: &'static str,
    sample: Sample,
}

const DELIVERY_STATUSES: &[&str] = shield_history::status::ALL;

const FAMILIES: &[Family] = &[
    Family {
        name: "shield_history_events",
        kind: "gauge",
        help: "Security events stored in the history database (retention removes old ones).",
        sample: Sample::Number("/events_total"),
    },
    Family {
        name: "shield_history_request_log_rows",
        kind: "gauge",
        help: "Rows in the request log (counted at most every 30 seconds).",
        sample: Sample::Number("/request_log_total"),
    },
    Family {
        name: "shield_history_queue_depth",
        kind: "gauge",
        help: "Events waiting for the history writer.",
        sample: Sample::Number("/history_queue/queue_depth"),
    },
    Family {
        name: "shield_history_enqueued_total",
        kind: "counter",
        help: "Events queued for the history writer since startup.",
        sample: Sample::Number("/history_queue/enqueued"),
    },
    Family {
        name: "shield_history_dropped_total",
        kind: "counter",
        help: "Events dropped because the history queue was full.",
        sample: Sample::Number("/history_queue/dropped"),
    },
    Family {
        name: "shield_history_write_failures_total",
        kind: "counter",
        help: "Failed history database writes.",
        sample: Sample::Number("/history_queue/write_failures"),
    },
    Family {
        name: "shield_history_request_log_dropped_total",
        kind: "counter",
        help: "Access records not written (queue full, write failure, or a second record of a request id that is already stored).",
        sample: Sample::Number("/history_queue/request_log_dropped"),
    },
    Family {
        name: "shield_history_block_queue_depth",
        kind: "gauge",
        help: "Block list changes waiting for the history writer.",
        sample: Sample::Number("/history_queue/block_queue_depth"),
    },
    Family {
        name: "shield_history_block_dropped_total",
        kind: "counter",
        help: "Block list changes not persisted (queue full or write failure).",
        sample: Sample::Number("/history_queue/block_dropped"),
    },
    Family {
        name: "shield_history_low_disk_dropped_total",
        kind: "counter",
        help: "Non-critical events and raw bodies skipped because free disk space was low.",
        sample: Sample::Number("/history_queue/low_disk_dropped"),
    },
    Family {
        name: "shield_history_mode",
        kind: "gauge",
        help: "History storage mode: 1 for the current one (durable, or memory when the \
               database could not be opened).",
        sample: Sample::Enum {
            pointer: "/history_mode",
            label: "mode",
            known: &["durable", "memory"],
        },
    },
    Family {
        name: "shield_degraded",
        kind: "gauge",
        help: "1 when a component is degraded (see GET /admin/status).",
        sample: Sample::Number("/degraded"),
    },
    Family {
        name: "shield_notify_deliveries",
        kind: "gauge",
        help: "Webhook deliveries in the outbox by status (counted at most every 30 seconds).",
        sample: Sample::ByKey {
            pointer: "/deliveries",
            label: "status",
            known: DELIVERY_STATUSES,
        },
    },
    Family {
        name: "shield_active_blocks",
        kind: "gauge",
        help: "Active blocks in the block list.",
        sample: Sample::Number("/active_blocks"),
    },
    Family {
        name: "shield_halt_global",
        kind: "gauge",
        help: "1 while the whole service is halted (kill switch), by scope: all requests or agent traffic only.",
        sample: Sample::Labelled {
            label: "scope",
            samples: &[("all", "/halt/global_all"), ("agents", "/halt/global_agents")],
        },
    },
    Family {
        name: "shield_halt_principals",
        kind: "gauge",
        help: "Principals (keys, users, addresses) halted by the kill switch, by scope.",
        sample: Sample::Labelled {
            label: "scope",
            samples: &[
                ("all", "/halt/principals_all"),
                ("agents", "/halt/principals_agents"),
            ],
        },
    },
    Family {
        name: "shield_halt_failsafe",
        kind: "gauge",
        help: "1 while the service is halted because the halt record could not be read or verified at startup.",
        sample: Sample::Number("/halt/failsafe"),
    },
    Family {
        name: "shield_halt_breaker_halts_total",
        kind: "counter",
        help: "Agent traffic halts the circuit breaker (halt.auto) engaged.",
        sample: Sample::Number("/autonomy/circuit_breaker/halts"),
    },
    Family {
        name: "shield_halt_breaker_clients",
        kind: "gauge",
        help: "Clients with critical agent findings counted by the circuit breaker within its window.",
        sample: Sample::Number("/autonomy/circuit_breaker/tracked"),
    },
    Family {
        name: "shield_halt_breaker_dropped_total",
        kind: "counter",
        help: "Clients the circuit breaker stopped following to make room for others (at most 50000 are followed).",
        sample: Sample::Number("/autonomy/circuit_breaker/dropped"),
    },
    Family {
        name: "shield_tool_calls_total",
        kind: "counter",
        help: "Tool calls in model responses counted by the autonomy budget (halt.budget), refused ones included.",
        sample: Sample::Number("/autonomy/tool_budget/calls"),
    },
    Family {
        name: "shield_tool_budget_refused_total",
        kind: "counter",
        help: "Responses and agent requests refused because a client's tool-call budget was used up.",
        sample: Sample::Number("/autonomy/tool_budget/refused"),
    },
    Family {
        name: "shield_tool_budget_halts_total",
        kind: "counter",
        help: "Agent traffic halts the autonomy budget engaged (action halt).",
        sample: Sample::Number("/autonomy/tool_budget/halts"),
    },
    Family {
        name: "shield_halt_refused_total",
        kind: "counter",
        help: "Requests and egress connections refused or ended by the kill switch, by the halt that applied.",
        sample: Sample::Labelled {
            label: "halt",
            samples: &[
                ("global_all", "/halt/refused/global_all"),
                ("global_agents", "/halt/refused/global_agents"),
                ("principal_all", "/halt/refused/principal_all"),
                ("principal_agents", "/halt/refused/principal_agents"),
            ],
        },
    },
    Family {
        name: "shield_halt_not_kept_total",
        kind: "counter",
        help: "Halts not kept by the kill switch: full (the principal halt table was full), invalid (a peer's halt or release this node would not keep) or unreadable (a peer's halt or release that could not be read or was stamped too far ahead of this clock).",
        sample: Sample::Labelled {
            label: "reason",
            samples: &[
                ("full", "/halt/not_kept/full"),
                ("invalid", "/halt/not_kept/invalid"),
                ("unreadable", "/halt/not_kept/unreadable"),
            ],
        },
    },
    Family {
        name: "shield_halt_record_write_failures_total",
        kind: "counter",
        help: "Failed writes of the halt record (halts stay in effect but are lost on a restart until a write succeeds; retried).",
        sample: Sample::Number("/halt/record/write_failures"),
    },
    Family {
        name: "shield_halt_evicted_total",
        kind: "counter",
        help: "Automatic halts released to make room for an operator's halt in a full halt table.",
        sample: Sample::Number("/halt/evicted"),
    },
    Family {
        name: "shield_notify_targets",
        kind: "gauge",
        help: "Configured webhook targets.",
        sample: Sample::Number("/notify_targets"),
    },
    Family {
        name: "shield_notify_target_consecutive_failures",
        kind: "gauge",
        help: "Consecutive failed deliveries per webhook target (circuit breaker).",
        sample: Sample::PerItem {
            pointer: "/circuits",
            id: "target_id",
            label: "target_id",
            field: "consecutive_failures",
        },
    },
    Family {
        name: "shield_notify_target_circuit_open_until_timestamp_seconds",
        kind: "gauge",
        help: "Unix time until which a webhook target's circuit is open (0: closed).",
        sample: Sample::PerItem {
            pointer: "/circuits",
            id: "target_id",
            label: "target_id",
            field: "open_until",
        },
    },
    Family {
        name: "shield_notify_backlog_dropped_total",
        kind: "counter",
        help: "Undelivered webhook deliveries dropped by the per-target backlog cap.",
        sample: Sample::Number("/notify/backlog_dropped"),
    },
    Family {
        name: "shield_notify_given_up_total",
        kind: "counter",
        help: "Webhook deliveries given up while a target was unreachable.",
        sample: Sample::Number("/notify/given_up"),
    },
    Family {
        name: "shield_notify_rate_limited_total",
        kind: "counter",
        help: "Webhook deliveries folded into a rate-limit digest.",
        sample: Sample::Number("/notify/rate_limited"),
    },
    Family {
        name: "shield_notify_bookkeeping_failures_total",
        kind: "counter",
        help: "Failed outbox bookkeeping operations of the webhook worker.",
        sample: Sample::Number("/notify/bookkeeping_failures"),
    },
    Family {
        name: "shield_notify_backoff_remaining_seconds",
        kind: "gauge",
        help: "Seconds the webhook worker still waits before using the database again.",
        sample: Sample::Number("/notify/backoff_remaining_s"),
    },
    Family {
        name: "shield_inspect_cache_hits_total",
        kind: "counter",
        help:
            "Message texts whose inspection result came from the cache (inbound.inspect_cache_mb).",
        sample: Sample::Number("/inspect_cache/hits"),
    },
    Family {
        name: "shield_inspect_cache_misses_total",
        kind: "counter",
        help: "Message texts inspected because the cache had no result for them.",
        sample: Sample::Number("/inspect_cache/misses"),
    },
    Family {
        name: "shield_inspect_cache_evictions_total",
        kind: "counter",
        help: "Inspection results evicted from the cache to make room.",
        sample: Sample::Number("/inspect_cache/evictions"),
    },
    Family {
        name: "shield_inspect_cache_bytes",
        kind: "gauge",
        help: "Bytes held by the inspection result cache.",
        sample: Sample::Number("/inspect_cache/bytes"),
    },
    Family {
        name: "shield_inspect_cache_capacity_bytes",
        kind: "gauge",
        help: "Size limit of the inspection result cache (0: off).",
        sample: Sample::Number("/inspect_cache/capacity_bytes"),
    },
    Family {
        name: "shield_inspect_slots",
        kind: "gauge",
        help: "Requests that may be inspected at the same time (inbound.inspect_concurrency).",
        sample: Sample::Number("/inspect_slots/slots"),
    },
    Family {
        name: "shield_inspect_slots_in_use",
        kind: "gauge",
        help: "Inspection slots in use.",
        sample: Sample::Number("/inspect_slots/in_use"),
    },
    Family {
        name: "shield_inspect_waiting",
        kind: "gauge",
        help: "Requests waiting for an inspection slot.",
        sample: Sample::Number("/inspect_slots/waiting"),
    },
    Family {
        name: "shield_inspect_busy_total",
        kind: "counter",
        help: "Requests that got no inspection slot within inbound.inspect_queue_wait_ms (503 inspection_busy; in shadow mode forwarded without inspection).",
        sample: Sample::Number("/inspect_slots/busy"),
    },
    Family {
        name: "shield_inspect_waits_total",
        kind: "counter",
        help: "Waits for an inspection slot that ended (with a slot, refused, or the client went away).",
        sample: Sample::Number("/inspect_slots/waits"),
    },
    Family {
        name: "shield_inspect_wait_seconds_total",
        kind: "counter",
        help: "Time spent waiting for inspection slots, in seconds.",
        sample: Sample::Number("/inspect_slots/wait_seconds"),
    },
    Family {
        name: "shield_classifier_slots",
        kind: "gauge",
        help: "Classifier passes that may run at the same time (inbound.detectors.classifier.concurrency; absent while the classifier is off).",
        sample: Sample::Number("/classifier_slots/slots"),
    },
    Family {
        name: "shield_classifier_slots_in_use",
        kind: "gauge",
        help: "Classifier slots in use.",
        sample: Sample::Number("/classifier_slots/in_use"),
    },
    Family {
        name: "shield_classifier_waiting",
        kind: "gauge",
        help: "Classifier passes waiting for a classifier slot.",
        sample: Sample::Number("/classifier_slots/waiting"),
    },
    Family {
        name: "shield_classifier_busy_total",
        kind: "counter",
        help: "Classifier passes that got no slot before their deadline (they fail like any classifier failure, see failure_policy).",
        sample: Sample::Number("/classifier_slots/busy"),
    },
    Family {
        name: "shield_classifier_waits_total",
        kind: "counter",
        help: "Waits for a classifier slot that ended (with a slot, refused, or the client went away).",
        sample: Sample::Number("/classifier_slots/waits"),
    },
    Family {
        name: "shield_classifier_wait_seconds_total",
        kind: "counter",
        help: "Time spent waiting for classifier slots, in seconds.",
        sample: Sample::Number("/classifier_slots/wait_seconds"),
    },
    Family {
        name: "shield_access_records_suppressed_total",
        kind: "counter",
        help: "Access records not written: refusals before a model was named (wrong key, rate limit, unknown path, blocked client) beyond the per-client allowance.",
        sample: Sample::Number("/access_records/suppressed_refused_total"),
    },
    Family {
        name: "shield_cluster_peer_connected",
        kind: "gauge",
        help: "1 while the last request to a cluster peer (send or comparison) succeeded.",
        sample: Sample::PerItem {
            pointer: "/cluster/peers",
            id: "name",
            label: "peer",
            field: "connected",
        },
    },
    Family {
        name: "shield_cluster_peer_queued",
        kind: "gauge",
        help: "Block-state changes waiting to be sent to a cluster peer.",
        sample: Sample::PerItem {
            pointer: "/cluster/peers",
            id: "name",
            label: "peer",
            field: "queued",
        },
    },
    Family {
        name: "shield_cluster_peer_sent_total",
        kind: "counter",
        help: "Block-state changes a cluster peer acknowledged.",
        sample: Sample::PerItem {
            pointer: "/cluster/peers",
            id: "name",
            label: "peer",
            field: "sent",
        },
    },
    Family {
        name: "shield_cluster_peer_dropped_total",
        kind: "counter",
        help: "Block-state changes dropped because a peer's queue was full (blocks and releases are repaired by the next comparison).",
        sample: Sample::PerItem {
            pointer: "/cluster/peers",
            id: "name",
            label: "peer",
            field: "dropped",
        },
    },
    Family {
        name: "shield_cluster_peer_failed_total",
        kind: "counter",
        help: "Failed requests to a cluster peer (send or comparison).",
        sample: Sample::PerItem {
            pointer: "/cluster/peers",
            id: "name",
            label: "peer",
            field: "failed",
        },
    },
    Family {
        name: "shield_cluster_peer_received_total",
        kind: "counter",
        help: "Changes received from a cluster peer that changed the state here.",
        sample: Sample::PerItem {
            pointer: "/cluster/peers",
            id: "name",
            label: "peer",
            field: "received",
        },
    },
    Family {
        name: "shield_cluster_peer_stale_total",
        kind: "counter",
        help: "Changes received from a cluster peer that were already known here (not newer).",
        sample: Sample::PerItem {
            pointer: "/cluster/peers",
            id: "name",
            label: "peer",
            field: "stale",
        },
    },
    Family {
        name: "shield_cluster_peer_restarts_total",
        kind: "counter",
        help: "Restarts of a cluster peer's sender or comparison task after a panic.",
        sample: Sample::PerItem {
            pointer: "/cluster/peers",
            id: "name",
            label: "peer",
            field: "restarts",
        },
    },
    Family {
        name: "shield_cluster_halts_received_total",
        kind: "counter",
        help: "Halt changes taken from a cluster peer.",
        sample: Sample::PerItem {
            pointer: "/cluster/peers",
            id: "name",
            label: "peer",
            field: "halts_received",
        },
    },
    Family {
        name: "shield_cluster_halt_failed_total",
        kind: "counter",
        help: "Failed halt exchanges with a cluster peer (retried). A peer of an earlier version without the exchange answers 404: halts are not replicated with it.",
        sample: Sample::PerItem {
            pointer: "/cluster/peers",
            id: "name",
            label: "peer",
            field: "halt_failed",
        },
    },
    Family {
        name: "shield_cluster_usage_backlog",
        kind: "gauge",
        help: "Usage deltas (rate limits, quotas, risk) waiting to be sent to a cluster peer, in client keys.",
        sample: Sample::PerItem {
            pointer: "/cluster/peers",
            id: "name",
            label: "peer",
            field: "usage_backlog",
        },
    },
    Family {
        name: "shield_cluster_usage_sent_total",
        kind: "counter",
        help: "Usage deltas a cluster peer acknowledged.",
        sample: Sample::PerItem {
            pointer: "/cluster/peers",
            id: "name",
            label: "peer",
            field: "usage_sent",
        },
    },
    Family {
        name: "shield_cluster_usage_dropped_total",
        kind: "counter",
        help: "Usage deltas dropped because a peer's backlog reached cluster.share.max_keys (local limits still apply).",
        sample: Sample::PerItem {
            pointer: "/cluster/peers",
            id: "name",
            label: "peer",
            field: "usage_dropped",
        },
    },
    Family {
        name: "shield_cluster_usage_failed_total",
        kind: "counter",
        help: "Failed usage hand-overs to a cluster peer (retried with the same sequence number).",
        sample: Sample::PerItem {
            pointer: "/cluster/peers",
            id: "name",
            label: "peer",
            field: "usage_failed",
        },
    },
    Family {
        name: "shield_cluster_usage_received_total",
        kind: "counter",
        help: "Usage deltas received from a cluster peer and applied here.",
        sample: Sample::PerItem {
            pointer: "/cluster/peers",
            id: "name",
            label: "peer",
            field: "usage_received",
        },
    },
    Family {
        name: "shield_cluster_usage_refused_total",
        kind: "counter",
        help: "Usage deltas received from a cluster peer and not applied (table full or not recognised).",
        sample: Sample::PerItem {
            pointer: "/cluster/peers",
            id: "name",
            label: "peer",
            field: "usage_refused",
        },
    },
    Family {
        name: "shield_cluster_share_pending",
        kind: "gauge",
        help: "Client keys with local usage not yet handed to the cluster peers.",
        sample: Sample::Number("/cluster/share/pending"),
    },
    Family {
        name: "shield_cluster_share_dropped_total",
        kind: "counter",
        help: "Local usage not handed over because the share table reached cluster.share.max_keys (local limits still apply).",
        sample: Sample::Number("/cluster/share/dropped"),
    },
    Family {
        name: "shield_cluster_listener_restarts_total",
        kind: "counter",
        help: "Restarts of the cluster listener task after a panic.",
        sample: Sample::Number("/cluster/listener_restarts"),
    },
    Family {
        name: "shield_cluster_rejected_total",
        kind: "counter",
        help: "Messages the cluster listener refused (signature, timestamp, replay, unknown sender, size, throttling).",
        sample: Sample::Number("/cluster/rejected"),
    },
    Family {
        name: "shield_siem_target_connected",
        kind: "gauge",
        help: "1 while a syslog (SIEM) target is connected (udp: once its socket exists).",
        sample: Sample::PerItem {
            pointer: "/siem",
            id: "name",
            label: "target",
            field: "connected",
        },
    },
    Family {
        name: "shield_siem_target_queued",
        kind: "gauge",
        help: "Syslog messages waiting to be sent to a target.",
        sample: Sample::PerItem {
            pointer: "/siem",
            id: "name",
            label: "target",
            field: "queued",
        },
    },
    Family {
        name: "shield_siem_target_sent_total",
        kind: "counter",
        help: "Syslog messages written to a target.",
        sample: Sample::PerItem {
            pointer: "/siem",
            id: "name",
            label: "target",
            field: "sent",
        },
    },
    Family {
        name: "shield_siem_target_dropped_total",
        kind: "counter",
        help: "Syslog messages discarded without being sent: the target's queue was full, or a udp message was given up after 5 send errors.",
        sample: Sample::PerItem {
            pointer: "/siem",
            id: "name",
            label: "target",
            field: "dropped",
        },
    },
    Family {
        name: "shield_siem_target_failed_total",
        kind: "counter",
        help: "Connect and send errors of a syslog target.",
        sample: Sample::PerItem {
            pointer: "/siem",
            id: "name",
            label: "target",
            field: "failed",
        },
    },
    Family {
        name: "shield_siem_target_restarts_total",
        kind: "counter",
        help: "Restarts of a syslog target's sender task after a panic.",
        sample: Sample::PerItem {
            pointer: "/siem",
            id: "name",
            label: "target",
            field: "restarts",
        },
    },
    Family {
        name: "shield_config_reloads_total",
        kind: "counter",
        help: "Configuration reloads since startup, by result.",
        sample: Sample::Labelled {
            label: "result",
            samples: &[
                ("applied", "/config_reload/applied_total"),
                ("rejected", "/config_reload/rejected_total"),
            ],
        },
    },
    Family {
        name: "shield_config_last_reload_successful",
        kind: "gauge",
        help: "1 when the last configuration reload (or the startup) succeeded.",
        sample: Sample::Number("/config_reload/last_successful"),
    },
    Family {
        name: "shield_config_last_reload_success_timestamp_seconds",
        kind: "gauge",
        help: "Unix time of the last successful configuration reload (or of the startup).",
        sample: Sample::Number("/config_reload/last_success_unix_s"),
    },
];

/// Renders the `/admin/metrics` JSON document in the text format. A family
/// whose value is missing (e.g. the notifier is not running) keeps its
/// `HELP` / `TYPE` lines and has no sample.
pub fn render(doc: &Value) -> String {
    let mut out = String::with_capacity(4096);
    for f in FAMILIES {
        let _ = writeln!(out, "# HELP {} {}", f.name, escape_help(f.help));
        let _ = writeln!(out, "# TYPE {} {}", f.name, f.kind);
        match &f.sample {
            Sample::Number(p) => {
                if let Some(v) = doc.pointer(p).and_then(number) {
                    sample(&mut out, f.name, &[], v);
                }
            }
            Sample::ByKey {
                pointer,
                label,
                known,
            } => {
                if let Some(map) = doc.pointer(pointer).and_then(Value::as_object) {
                    let mut keys: Vec<&str> = known.to_vec();
                    for k in map.keys() {
                        if !keys.contains(&k.as_str()) {
                            keys.push(k);
                        }
                    }
                    keys.sort_unstable();
                    for k in keys {
                        let v = map.get(k).and_then(number).unwrap_or(0.0);
                        sample(&mut out, f.name, &[(label, k)], v);
                    }
                }
            }
            Sample::Enum {
                pointer,
                label,
                known,
            } => {
                if let Some(cur) = doc.pointer(pointer).and_then(Value::as_str) {
                    let mut values: Vec<&str> = known.to_vec();
                    if !values.contains(&cur) {
                        values.push(cur);
                    }
                    for v in values {
                        sample(
                            &mut out,
                            f.name,
                            &[(label, v)],
                            f64::from(u8::from(v == cur)),
                        );
                    }
                }
            }
            Sample::PerItem {
                pointer,
                id,
                label,
                field,
            } => {
                if let Some(items) = doc.pointer(pointer).and_then(Value::as_array) {
                    for item in items {
                        let Some(name) = item.get(*id).and_then(Value::as_str) else {
                            continue;
                        };
                        let v = match item.get(*field) {
                            Some(Value::String(t)) => unix_seconds(t).unwrap_or(0.0),
                            Some(v) => number(v).unwrap_or(0.0),
                            None => 0.0,
                        };
                        sample(&mut out, f.name, &[(label, name)], v);
                    }
                }
            }
            Sample::Labelled { label, samples } => {
                for (value, p) in *samples {
                    if let Some(v) = doc.pointer(p).and_then(number) {
                        sample(&mut out, f.name, &[(label, value)], v);
                    }
                }
            }
        }
    }
    out
}

/// A JSON number, or a boolean as 0 / 1.
fn number(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::Bool(b) => Some(f64::from(u8::from(*b))),
        _ => None,
    }
}

fn unix_seconds(rfc3339: &str) -> Option<f64> {
    shield_core::datetime::parse_rfc3339(rfc3339)
        .ok()
        .map(|t| shield_core::datetime::unix_millis(t).div_euclid(1000) as f64)
}

fn sample(out: &mut String, name: &str, labels: &[(&str, &str)], value: f64) {
    out.push_str(name);
    if !labels.is_empty() {
        out.push('{');
        for (i, (k, v)) in labels.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(k);
            out.push_str("=\"");
            escape_label(out, v);
            out.push('"');
        }
        out.push('}');
    }
    out.push(' ');
    format_value(out, value);
    out.push('\n');
}

/// Integers without a fraction (counters are integers), else the shortest
/// float form; non-finite values as the format spells them.
fn format_value(out: &mut String, v: f64) {
    if v.is_nan() {
        out.push_str("NaN");
    } else if v.is_infinite() {
        out.push_str(if v > 0.0 { "+Inf" } else { "-Inf" });
    } else if v.fract() == 0.0 && v.abs() < 9.0e15 {
        let _ = write!(out, "{}", v as i64);
    } else {
        let _ = write!(out, "{v}");
    }
}

/// Label values: backslash, double quote and line feed are escaped.
fn escape_label(out: &mut String, v: &str) {
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
}

/// HELP text: backslash and line feed are escaped.
fn escape_help(v: &str) -> String {
    v.replace('\\', "\\\\").replace('\n', "\\n")
}

/// Whether a `GET /admin/metrics` asks for the text format: `format` (the
/// query parameter) wins (`prometheus` / `json`; anything else is an
/// error), else the `Accept` header decides (see the module docs).
pub fn wants_prometheus(format: Option<&str>, accept: Option<&str>) -> Result<bool, String> {
    match format.map(str::trim) {
        Some(f) if f.eq_ignore_ascii_case("prometheus") => return Ok(true),
        Some(f) if f.eq_ignore_ascii_case("json") => return Ok(false),
        Some(f) => {
            return Err(format!(
                "unknown format {:?}: use format=json or format=prometheus",
                f.chars().take(40).collect::<String>()
            ))
        }
        None => {}
    }
    let Some(accept) = accept else {
        return Ok(false);
    };
    let (mut text, mut json) = (0.0f32, 0.0f32);
    for range in accept.split(',') {
        let mut parts = range.split(';');
        let media = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        let mut q = 1.0f32;
        for p in parts {
            if let Some((k, v)) = p.split_once('=') {
                if k.trim().eq_ignore_ascii_case("q") {
                    q = v.trim().parse::<f32>().unwrap_or(0.0).clamp(0.0, 1.0);
                }
            }
        }
        match media.as_str() {
            "text/plain" | "application/openmetrics-text" => text = text.max(q),
            "application/json" => json = json.max(q),
            _ => {}
        }
    }
    Ok(text > 0.0 && text > json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn negotiation() {
        let w = |f: Option<&str>, a: Option<&str>| wants_prometheus(f, a).unwrap();
        assert!(!w(None, None));
        assert!(!w(None, Some("*/*")));
        assert!(!w(None, Some("application/json")));
        assert!(w(None, Some("text/plain")));
        assert!(w(None, Some("text/plain; version=0.0.4")));
        // Prometheus 2.x / 3.x scrape header.
        assert!(w(
            None,
            Some(
                "application/openmetrics-text;version=1.0.0;q=0.5,\
                 application/openmetrics-text;version=0.0.1;q=0.4,\
                 text/plain;version=0.0.4;q=0.3,*/*;q=0.2"
            )
        ));
        assert!(!w(None, Some("application/json, text/plain;q=0.5")));
        assert!(!w(None, Some("text/plain;q=0")));
        assert!(!w(None, Some("text/plain;q=0.5, application/json;q=0.5")));
        assert!(w(Some("prometheus"), Some("application/json")));
        assert!(!w(Some("json"), Some("text/plain")));
        assert!(wants_prometheus(Some("xml"), None).is_err());
    }

    #[test]
    fn escaping_and_values() {
        let mut s = String::new();
        sample(&mut s, "m", &[("l", "a\\b\"c\nd")], 3.0);
        assert_eq!(s, "m{l=\"a\\\\b\\\"c\\nd\"} 3\n");
        let mut s = String::new();
        format_value(&mut s, 0.25);
        assert_eq!(s, "0.25");
        assert_eq!(escape_help("a\\b\nc"), "a\\\\b\\nc");
    }

    #[test]
    fn renders_every_family() {
        let doc = json!({
            "events_total": 5, "request_log_total": 2,
            "history_queue": {"queue_depth": 0, "enqueued": 7, "dropped": 0, "write_failures": 0,
                "request_log_dropped": 0, "block_queue_depth": 0, "block_dropped": 0,
                "low_disk_dropped": 0},
            "history_mode": "durable", "degraded": false,
            "deliveries": {"pending": 1, "weird": 2},
            "active_blocks": 3, "notify_targets": 1,
            "circuits": [{"target_id": "t\"1", "consecutive_failures": 2,
                          "open_until": "2026-01-01T00:00:00Z"}],
            "notify": {"backlog_dropped": 0, "given_up": 0, "rate_limited": 0,
                       "bookkeeping_failures": 0, "backoff_remaining_s": 0},
            "inspect_slots": {"slots": 8, "in_use": 3, "waiting": 2, "busy": 5, "waits": 9,
                              "wait_seconds": 1.25},
            "classifier_slots": {"slots": 3, "in_use": 1, "waiting": 4, "busy": 6, "waits": 7,
                                 "wait_seconds": 0.5},
            "config_reload": {"applied_total": 1, "rejected_total": 2, "last_successful": false,
                              "last_success_unix_s": 1700000000},
            "halt": {"global_all": 0, "global_agents": 1, "failsafe": false,
                     "principals_all": 2, "principals_agents": 0,
                     "refused": {"global_all": 0, "global_agents": 7, "principal_all": 1,
                                 "principal_agents": 0},
                     "not_kept": {"full": 5, "invalid": 0, "unreadable": 3}, "evicted": 2,
                     "record": {"writes": 9, "write_failures": 1}},
            "autonomy": {"circuit_breaker": {"enabled": true, "tracked": 4, "halts": 1,
                                             "dropped": 0},
                         "tool_budget": {"enabled": true, "calls": 12, "refused": 3,
                                         "events": 1, "halts": 0, "clients": 2}},
        });
        let text = render(&doc);
        assert!(
            text.contains("shield_history_mode{mode=\"durable\"} 1\n"),
            "{text}"
        );
        assert!(text.contains("shield_history_mode{mode=\"memory\"} 0\n"));
        assert!(text.contains("shield_notify_deliveries{status=\"dead\"} 0\n"));
        assert!(text.contains("shield_notify_deliveries{status=\"weird\"} 2\n"));
        assert!(text.contains(
            "shield_notify_target_circuit_open_until_timestamp_seconds{target_id=\"t\\\"1\"} \
             1767225600\n"
        ));
        assert!(text.contains("shield_config_reloads_total{result=\"rejected\"} 2\n"));
        assert!(text.contains("shield_config_last_reload_successful 0\n"));
        assert!(text.contains("shield_degraded 0\n"));
        for line in [
            "shield_halt_global{scope=\"all\"} 0",
            "shield_halt_global{scope=\"agents\"} 1",
            "shield_halt_principals{scope=\"all\"} 2",
            "shield_halt_failsafe 0",
            "shield_halt_refused_total{halt=\"global_agents\"} 7",
            "shield_halt_not_kept_total{reason=\"full\"} 5",
            "shield_halt_not_kept_total{reason=\"invalid\"} 0",
            "shield_halt_evicted_total 2",
            "shield_halt_not_kept_total{reason=\"unreadable\"} 3",
            "shield_halt_record_write_failures_total 1",
            "shield_halt_breaker_halts_total 1",
            "shield_halt_breaker_clients 4",
            "shield_halt_breaker_dropped_total 0",
            "shield_tool_calls_total 12",
            "shield_tool_budget_refused_total 3",
            "shield_tool_budget_halts_total 0",
        ] {
            assert!(text.contains(&format!("\n{line}\n")), "{line}: {text}");
        }
        for line in [
            "shield_inspect_slots 8",
            "shield_inspect_slots_in_use 3",
            "shield_inspect_waiting 2",
            "shield_inspect_busy_total 5",
            "shield_inspect_waits_total 9",
            "shield_inspect_wait_seconds_total 1.25",
            "shield_classifier_slots 3",
            "shield_classifier_slots_in_use 1",
            "shield_classifier_waiting 4",
            "shield_classifier_busy_total 6",
            "shield_classifier_waits_total 7",
            "shield_classifier_wait_seconds_total 0.5",
        ] {
            assert!(text.contains(&format!("\n{line}\n")), "{line}: {text}");
        }
        for f in FAMILIES {
            assert!(text.contains(&format!("# TYPE {} {}\n", f.name, f.kind)));
            if f.kind == "counter" {
                assert!(f.name.ends_with("_total"), "{}", f.name);
            } else {
                assert!(!f.name.ends_with("_total"), "{}", f.name);
            }
        }
        // Missing parts keep HELP / TYPE without samples.
        let text = render(&json!({}));
        assert!(text.contains("# TYPE shield_active_blocks gauge\n"));
        assert!(!text.contains("\nshield_active_blocks "));
    }

    /// The classifier's slots are samples only while it is on (`null`).
    #[test]
    fn classifier_slots_follow_the_classifier() {
        let text = render(&json!({"classifier_slots": null}));
        assert!(text.contains("# TYPE shield_classifier_slots gauge\n"));
        assert!(text.contains("# TYPE shield_classifier_busy_total counter\n"));
        assert!(!text.contains("\nshield_classifier_slots "), "{text}");
        assert!(!text.contains("\nshield_classifier_busy_total "), "{text}");
        let text = render(
            &json!({"classifier_slots": {"slots": 2, "in_use": 0, "waiting": 0,
            "busy": 0, "waits": 3, "wait_seconds": 0.0}}),
        );
        assert!(text.contains("\nshield_classifier_slots 2\n"), "{text}");
        assert!(
            text.contains("\nshield_classifier_busy_total 0\n"),
            "{text}"
        );
    }

    /// Halt replication per cluster peer: what was taken and what failed.
    #[test]
    fn halt_exchanges_per_peer() {
        let text = render(&json!({"cluster": {"peers": [
            {"name": "shield-b", "halts_received": 4, "halt_failed": 2}
        ]}}));
        for line in [
            "shield_cluster_halts_received_total{peer=\"shield-b\"} 4",
            "shield_cluster_halt_failed_total{peer=\"shield-b\"} 2",
        ] {
            assert!(text.contains(&format!("\n{line}\n")), "{line}: {text}");
        }
    }
}
