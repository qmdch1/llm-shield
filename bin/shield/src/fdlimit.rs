//! Open-file limit (`RLIMIT_NOFILE`) handling at startup.
//!
//! Every proxied connection holds two descriptors (the client socket and
//! its upstream socket), so `inbound.http.max_connections` (8192 by
//! default) needs about 2 x 8192 descriptors plus the listeners, the
//! history database, log output and the admin / egress listeners. Outside
//! systemd (`LimitNOFILE=65536` in the shipped unit) the soft limit is
//! often 1024, and the proxy would answer with EMFILE errors (`accept`
//! failures, 502s on upstream connects) long before the configured cap.
//!
//! At startup the soft limit is raised toward the hard limit (an
//! unprivileged operation; nothing is done when it is already high
//! enough). If it is still too low, the effective `max_connections` is
//! lowered to what fits, with a warning: excess clients then wait in the
//! listen backlog instead of failing.

use shield_config::Config;

/// Descriptors per proxied connection: client socket + upstream socket.
const PER_CONNECTION: u64 = 2;
/// Listeners, history database (+WAL, shm), log output, DNS, `nft`
/// pipes, over-cap 429 responders and some slack.
const BASE: u64 = 256 + shield_proxy::OVER_CAP_RESPONDERS as u64;
/// Never clamp `max_connections` below this.
const MIN_CONNECTIONS: usize = 64;
/// Raise the soft limit at least this far when raising at all (when the
/// hard limit allows), so later config changes rarely hit the limit.
const COMFORTABLE: u64 = 65_536;

/// Descriptors needed besides the API connections.
fn other(cfg: &Config) -> u64 {
    let admin = cfg
        .listen
        .admin
        .map_or(0, |_| cfg.admin.max_connections as u64);
    let egress = cfg
        .listen
        .egress
        .map_or(0, |_| PER_CONNECTION * cfg.egress.max_tunnels as u64);
    BASE + admin + egress
}

/// Descriptors the configuration needs (`max_connections: 0` counts as
/// the default 8192 for the purpose of raising the limit).
pub fn required(cfg: &Config) -> u64 {
    let conns = match cfg.inbound.http.max_connections {
        0 => 8192,
        n => n as u64,
    };
    other(cfg) + PER_CONNECTION * conns
}

/// `max_connections` that fits `soft` descriptors (`None` = unlimited).
/// `configured` 0 means "no cap": it is capped only by the limit.
pub fn effective_max_connections(configured: usize, soft: Option<u64>, other: u64) -> usize {
    let Some(soft) = soft else {
        return configured;
    };
    let fit = usize::try_from(soft.saturating_sub(other) / PER_CONNECTION)
        .unwrap_or(usize::MAX)
        .max(MIN_CONNECTIONS);
    match configured {
        0 => fit,
        n => n.min(fit),
    }
}

/// Soft limit candidates when raising from below `need`, best first:
/// `need` but at least [`COMFORTABLE`], the hard limit (capped at 2^20;
/// macOS reports an unlimited hard limit but refuses more than
/// `kern.maxfilesperproc`), just `need`, the macOS `OPEN_MAX` (10240).
/// None exceeds the hard limit.
fn candidates(need: u64, hard: Option<u64>) -> Vec<u64> {
    let cap = hard.unwrap_or(1 << 20).min(1 << 20);
    let mut v = vec![
        need.max(COMFORTABLE).min(cap),
        cap,
        need.min(cap),
        10_240.min(cap),
    ];
    v.dedup();
    v
}

/// Raises the soft `RLIMIT_NOFILE` toward the hard limit when it is below
/// what `cfg` needs and clamps `cfg.inbound.http.max_connections` to what
/// the resulting limit holds. Logs what it did.
pub fn apply(cfg: &mut Config) {
    let need = required(cfg);
    let Some((soft, hard)) = raise(need) else {
        return;
    };
    let configured = cfg.inbound.http.max_connections;
    let effective = effective_max_connections(configured, soft, other(cfg));
    if effective == configured {
        return;
    }
    cfg.inbound.http.max_connections = effective;
    if configured == 0 {
        tracing::info!(
            max_connections = effective,
            soft_limit = soft,
            "inbound.http.max_connections is 0 (no cap): capped at what the open-file limit holds"
        );
    } else {
        tracing::warn!(
            configured,
            effective,
            soft_limit = soft,
            hard_limit = hard,
            needed = need,
            "open-file limit too low for inbound.http.max_connections: serving at most {effective} \
             connections (more wait in the listen backlog). Raise the limit (systemd \
             LimitNOFILE=, docker --ulimit nofile=, ulimit -n) or lower max_connections"
        );
    }
}

/// Raises the soft limit to at least `need` when it is lower (toward the
/// hard limit). Returns the resulting (soft, hard), `None` meaning
/// unlimited; `None` overall when limits are not supported here.
#[cfg(unix)]
fn raise(need: u64) -> Option<(Option<u64>, Option<u64>)> {
    use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
    let cur = getrlimit(Resource::Nofile);
    let (soft, hard) = (cur.current, cur.maximum);
    if soft.is_none_or(|s| s >= need) {
        return Some((soft, hard));
    }
    let before = soft;
    for want in candidates(need, hard) {
        if before.is_some_and(|s| want <= s) {
            continue;
        }
        let new = Rlimit {
            current: Some(want),
            maximum: hard,
        };
        if setrlimit(Resource::Nofile, new).is_ok() {
            tracing::info!(
                from = before,
                to = want,
                hard_limit = hard,
                "raised the open-file soft limit"
            );
            return Some((Some(want), hard));
        }
    }
    Some((before, hard))
}

#[cfg(not(unix))]
fn raise(_need: u64) -> Option<(Option<u64>, Option<u64>)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(extra: &str) -> Config {
        Config::from_yaml_str_with(
            &format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: secret }} ] }}\n{extra}"
            ),
            |_| None,
        )
        .unwrap()
    }

    #[test]
    fn required_counts_two_per_connection_plus_listeners() {
        let c = cfg("");
        assert_eq!(required(&c), BASE + 2 * 8192);
        let c = cfg(
            "listen: { admin: '127.0.0.1:9000' }\ninbound: { http: { max_connections: 100 } }\n",
        );
        assert_eq!(required(&c), BASE + 64 + 200);
        let c = cfg("inbound: { http: { max_connections: 0 } }\n");
        assert_eq!(
            required(&c),
            BASE + 2 * 8192,
            "0 = no cap: aim for the default"
        );
    }

    #[test]
    fn clamps_to_the_limit() {
        // 1024 descriptors: (1024 - 320) / 2.
        assert_eq!(effective_max_connections(8192, Some(1024), 320), 352);
        // Enough: unchanged.
        assert_eq!(effective_max_connections(8192, Some(65_536), 320), 8192);
        // Unlimited soft limit: unchanged, also "no cap".
        assert_eq!(effective_max_connections(8192, None, 320), 8192);
        assert_eq!(effective_max_connections(0, None, 320), 0);
        // "No cap" becomes what fits.
        assert_eq!(effective_max_connections(0, Some(65_536), 320), 32_608);
        // Tiny limits keep a floor.
        assert_eq!(
            effective_max_connections(8192, Some(100), 320),
            MIN_CONNECTIONS
        );
    }

    #[test]
    fn raise_candidates() {
        // Hard limit high: a comfortable 65536 first, then the hard limit.
        assert_eq!(candidates(16_704, Some(524_288))[..2], [65_536, 524_288]);
        assert_eq!(candidates(100_000, Some(524_288))[0], 100_000);
        // Unlimited hard limit (macOS): capped, with smaller fallbacks.
        let c = candidates(16_704, None);
        assert_eq!(c[..2], [65_536, 1 << 20]);
        assert!(c.contains(&16_704) && c.contains(&10_240), "{c:?}");
        // Hard limit below the need: only the hard limit is possible.
        assert!(candidates(16_704, Some(4096)).iter().all(|&v| v <= 4096));
    }

    #[cfg(unix)]
    #[test]
    fn raise_never_lowers_the_limit() {
        let before = rustix::process::getrlimit(rustix::process::Resource::Nofile).current;
        let (soft, _) = raise(64).unwrap();
        assert_eq!(soft, before, "already enough: untouched");
    }
}
