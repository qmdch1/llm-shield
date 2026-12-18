//! Connects the proxy's shared usage (`shield_proxy::share`) to the
//! cluster link (`shield_cluster::usage`), `cluster.share`: the two crates
//! do not depend on each other, so the binary converts between their
//! plain data types. Always the current configuration snapshot: the usage
//! state is shared by every snapshot, the rate limiters are the current
//! ones.

use std::sync::Arc;

use shield_cluster::{RateUsage, RiskUsage, TokenUsage, Usage, UsageApplied, UsageExchange};
use shield_core::datetime::{parse_date, Date};
use shield_proxy::share::{Limiter, SharedRate, SharedRisk, SharedTokens, SharedUsage};
use shield_proxy::LiveState;

pub(crate) struct ShareBridge {
    live: LiveState,
}

/// Turns sharing on in the proxy and starts it on the cluster link (when
/// `cluster.share` shares something). Returns whether it runs.
pub(crate) async fn start(cluster: &shield_cluster::Cluster, live: &LiveState) -> bool {
    let cfg = cluster.share_config().clone();
    if !cfg.any() {
        return false;
    }
    let peers = cluster.stats().peers.len();
    live.state().share_enable(&cfg, peers);
    cluster
        .share_usage(Arc::new(ShareBridge { live: live.clone() }))
        .await
}

fn day_string(d: Date) -> String {
    format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
}

impl UsageExchange for ShareBridge {
    fn drain(&self) -> Usage {
        let u = self.live.state().share_drain();
        Usage {
            rates: u
                .rates
                .into_iter()
                .map(|r| RateUsage {
                    limiter: r.limiter.name().to_string(),
                    key: r.key,
                    n: r.n,
                    v: tokio::time::Instant::from_std(r.v),
                    cell: r.cell,
                })
                .collect(),
            tokens: u
                .tokens
                .into_iter()
                .map(|t| TokenUsage {
                    bucket: t.bucket,
                    day: day_string(t.day),
                    tokens: t.tokens,
                })
                .collect(),
            risk: u
                .risk
                .into_iter()
                .map(|r| RiskUsage {
                    principal: r.principal,
                    add: r.add,
                    at: tokio::time::Instant::from_std(r.at),
                    window: r.window,
                    fingerprints: r.fingerprints,
                })
                .collect(),
        }
    }

    fn apply(&self, _peer: &str, usage: Usage) -> UsageApplied {
        let mut unreadable = 0u32;
        let shared = SharedUsage {
            rates: usage
                .rates
                .into_iter()
                .filter_map(|r| {
                    let Some(limiter) = Limiter::from_name(&r.limiter) else {
                        unreadable += 1;
                        return None;
                    };
                    Some(SharedRate {
                        limiter,
                        key: r.key,
                        n: r.n,
                        v: r.v.into_std(),
                        cell: r.cell,
                    })
                })
                .collect(),
            tokens: usage
                .tokens
                .into_iter()
                .filter_map(|t| {
                    let Ok(day) = parse_date(&t.day) else {
                        unreadable += 1;
                        return None;
                    };
                    Some(SharedTokens {
                        bucket: t.bucket,
                        day,
                        tokens: t.tokens,
                    })
                })
                .collect(),
            risk: usage
                .risk
                .into_iter()
                .map(|r| SharedRisk {
                    principal: r.principal,
                    add: r.add,
                    at: r.at.into_std(),
                    window: r.window,
                    fingerprints: r.fingerprints,
                })
                .collect(),
        };
        let done = self.live.state().share_apply(&shared);
        UsageApplied {
            applied: done.applied,
            dropped: done.dropped + unreadable,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_round_trip() {
        let d = parse_date("2026-02-03").unwrap();
        assert_eq!(day_string(d), "2026-02-03");
        assert!(shield_cluster::protocol::valid_day(&day_string(d)));
    }

    /// The proxy and the protocol agree on the largest entry.
    #[test]
    fn entry_limits_agree() {
        assert_eq!(
            shield_proxy::share::MAX_PEER_TOKENS,
            shield_cluster::protocol::MAX_TOKENS
        );
        assert_eq!(
            shield_proxy::share::MAX_RISK_ADD,
            shield_cluster::protocol::MAX_RISK_ADD
        );
    }
}
