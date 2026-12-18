//! `cluster` section: several Shield instances behind one load balancer
//! share their block state. A block, a release, a forgiven principal and
//! the violations that lead to an automatic block are sent to the other
//! instances (the peers), so a client that is blocked on one instance is
//! blocked on all of them and cannot collect its strikes on one instance
//! at a time.
//!
//! With `cluster.share` (on by default) the instances also share their
//! usage: rate-limit counters, token quotas and cumulative risk scores add
//! up across the instances, within a stated bound (see
//! [`ClusterShareConfig`]). What is not shared: the history database and
//! the audit chain (tamper evidence is per host; the SIEM holds the shared
//! copy).
//!
//! Field names below are a contract: add fields freely, do not rename or
//! remove them.

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::duration::DurationSpec;

/// Block-state replication between Shield instances (`cluster`). No peer
/// and no listener = off; when either is set both are required (an
/// instance must receive its peers' changes as well as send its own).
/// The protocol, its guarantees and its limits are described in the
/// `shield-cluster` crate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterConfig {
    /// Name of this instance in the peers' records and logs. Default:
    /// `notify.node`, else the machine's host name. Must differ from every
    /// peer's name.
    #[serde(default)]
    pub node: Option<String>,
    /// Address the peer listener binds: where the other instances send
    /// their changes. TLS (`tls`) is required unless it is loopback.
    #[serde(default)]
    pub listen: Option<SocketAddr>,
    /// Certificate and key of the peer listener, and the CA that issued
    /// the peers' certificates.
    #[serde(default)]
    pub tls: Option<ClusterTlsConfig>,
    /// File with the secret every instance of the cluster shares (at
    /// least 32 bytes after surrounding whitespace, mode 0600 / 0400; a
    /// file writable by group or others is refused like the history keys).
    /// Every message between peers is authenticated with it (HMAC-SHA256
    /// over a timestamp, a nonce, the sender's node name, the method, the
    /// path and the body; responses too); a message with a wrong or
    /// missing signature, a timestamp more than 30 s off, a repeated nonce
    /// or an unknown sender is refused. Whoever holds it can block and
    /// unblock any principal on every instance.
    #[serde(default)]
    pub secret_file: Option<PathBuf>,
    /// The other instances.
    #[serde(default)]
    pub peers: Vec<ClusterPeer>,
    /// How often an instance compares its active blocks with each peer's,
    /// to repair what a lost message or a restart left out.
    #[serde(default = "d_sync_interval")]
    pub sync_interval: DurationSpec,
    /// Changes kept per peer while it is unreachable (plus the batch being
    /// sent). When the queue is full the oldest change is dropped and
    /// counted; the next full comparison repairs dropped blocks and
    /// releases (dropped strikes and auth failures are not repaired).
    /// Must be > 0.
    #[serde(default = "d_queue_size")]
    pub queue_size: usize,
    /// Sharing of usage counters between the instances (rate limits,
    /// token quotas, risk scores).
    #[serde(default)]
    pub share: ClusterShareConfig,
}

/// Usage shared between the instances (`cluster.share`). The request path
/// never waits for a peer: each instance decides with what it knows (its
/// own usage and what the peers reported so far) and reports its own
/// usage every `interval_ms`. Limits are therefore enforced on the
/// combined usage with a bounded overshoot (the usage of the last
/// interval plus the link latency on the other instances, and, during a
/// partition, each side's own allowance); the `shield-cluster` crate
/// documents the bound. Every instance must run the same
/// `inbound.rate_limit`, `inbound.quota` and `inbound.risk` settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterShareConfig {
    /// Rate-limit buckets (`inbound.rate_limit`: per IP, key, user, JWT
    /// user and organisation) count the requests served by every instance.
    #[serde(default = "d_true")]
    pub rate_limits: bool,
    /// Token quotas (`inbound.quota`) count the tokens charged on every
    /// instance (settled charges; reservations in flight stay local).
    #[serde(default = "d_true")]
    pub quotas: bool,
    /// Cumulative risk scores (`inbound.risk`) add the contributions
    /// counted on every instance (oracle fingerprints stay local).
    #[serde(default = "d_true")]
    pub risk: bool,
    /// How often an instance sends its usage to the peers, in
    /// milliseconds (50..=10000). Shorter means a smaller overshoot and
    /// more messages.
    #[serde(default = "d_share_interval_ms")]
    pub interval_ms: u64,
    /// Most distinct client keys of each kind (rate-limit buckets, quota
    /// buckets, risk principals) waiting to be sent, per peer, and most
    /// client keys a peer may add to this instance's tables. Beyond it the
    /// usage of new keys is dropped and counted (never the local limits).
    /// Must be > 0.
    #[serde(default = "d_share_max_keys")]
    pub max_keys: usize,
}

impl Default for ClusterShareConfig {
    fn default() -> Self {
        Self {
            rate_limits: true,
            quotas: true,
            risk: true,
            interval_ms: d_share_interval_ms(),
            max_keys: d_share_max_keys(),
        }
    }
}

impl ClusterShareConfig {
    /// Something is shared.
    pub fn any(&self) -> bool {
        self.rate_limits || self.quotas || self.risk
    }
}

/// TLS of the peer link (`cluster.tls`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterTlsConfig {
    /// Certificate (PEM, with its chain) of this instance's peer listener.
    pub cert: PathBuf,
    /// Its private key (PEM).
    pub key: PathBuf,
    /// PEM bundle of the CAs that issued the peers' certificates. Default:
    /// the operating system's trust store.
    #[serde(default)]
    pub ca: Option<PathBuf>,
}

/// One other instance (`cluster.peers[]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterPeer {
    /// The peer's `cluster.node` name.
    pub name: String,
    /// Base URL of the peer's listener (`cluster.listen` there), e.g.
    /// `https://shield-02.corp.local:9443`. `http://` only for loopback.
    pub url: String,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            node: None,
            listen: None,
            tls: None,
            secret_file: None,
            peers: Vec::new(),
            sync_interval: d_sync_interval(),
            queue_size: d_queue_size(),
            share: ClusterShareConfig::default(),
        }
    }
}

impl ClusterConfig {
    /// Replication is configured (a listener or at least one peer).
    pub fn enabled(&self) -> bool {
        self.listen.is_some() || !self.peers.is_empty()
    }
}

/// A node name: 1..=64 characters of `[A-Za-z0-9._-]`.
fn valid_node_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// `http://` URL whose host is loopback (`127.0.0.0/8`, `[::1]`,
/// `localhost`), checked on the host itself (not a prefix, so
/// `http://localhost.example` is not loopback).
fn loopback_http(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return false;
    }
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn d_sync_interval() -> DurationSpec {
    DurationSpec(std::time::Duration::from_secs(60))
}
fn d_queue_size() -> usize {
    10_000
}
fn d_true() -> bool {
    true
}
fn d_share_interval_ms() -> u64 {
    250
}
fn d_share_max_keys() -> usize {
    100_000
}

/// Configuration errors of the `cluster` section. Problems that only show
/// at start-up (an unreadable secret or certificate) are not errors: the
/// cluster link then disables itself and Shield keeps serving.
pub(crate) fn validate(cfg: &ClusterConfig, errors: &mut Vec<String>) {
    if !cfg.enabled() {
        return;
    }
    if cfg.queue_size == 0 {
        errors.push("cluster.queue_size must be > 0".into());
    }
    if cfg.sync_interval.0 < std::time::Duration::from_secs(5) {
        errors.push("cluster.sync_interval must be at least 5s".into());
    }
    if !(50..=10_000).contains(&cfg.share.interval_ms) {
        errors.push("cluster.share.interval_ms must be 50..=10000".into());
    }
    if cfg.share.max_keys == 0 {
        errors.push("cluster.share.max_keys must be > 0".into());
    }
    if cfg.listen.is_none() {
        errors.push(
            "cluster needs cluster.listen: the address the other instances send their changes to"
                .into(),
        );
    }
    if cfg.peers.is_empty() {
        errors.push("cluster needs at least one entry in cluster.peers".into());
    }
    if let Some(node) = &cfg.node {
        if !valid_node_name(node) {
            errors.push("cluster.node must be 1..=64 characters of [A-Za-z0-9._-]".into());
        }
    }
    if cfg.secret_file.is_none() {
        errors.push(
            "cluster needs cluster.secret_file: the secret shared by every instance \
             (e.g. `openssl rand -hex 32 > /etc/shield/secrets/cluster.key`, mode 0600)"
                .into(),
        );
    }
    if let Some(addr) = cfg.listen {
        if !addr.ip().is_loopback() && cfg.tls.is_none() {
            errors.push(format!(
                "cluster.listen {addr} is not loopback: cluster.tls (cert, key) is required"
            ));
        }
    }
    let mut names = std::collections::HashSet::new();
    for (i, p) in cfg.peers.iter().enumerate() {
        if !valid_node_name(&p.name) {
            errors.push(format!(
                "cluster.peers[{i}].name must be 1..=64 characters of [A-Za-z0-9._-]"
            ));
        }
        if !names.insert(p.name.as_str()) {
            errors.push(format!(
                "cluster.peers[{i}].name {:?} is listed twice",
                p.name
            ));
        }
        if cfg.node.as_deref() == Some(p.name.as_str()) {
            errors.push(format!(
                "cluster.peers[{i}].name {:?} is this instance's own cluster.node",
                p.name
            ));
        }
        if !(p.url.starts_with("https://") || loopback_http(&p.url)) {
            errors.push(format!(
                "cluster.peers[{i}].url must be https:// (http:// only for loopback; {})",
                crate::validate::url_scheme_hint(&p.url)
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::Config;

    fn load(extra: &str) -> Result<Config, crate::ConfigError> {
        Config::from_yaml_str_with(
            &format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: secret }} ] }}\n{extra}"
            ),
            |_| None,
        )
    }

    #[test]
    fn off_by_default_and_validated_when_on() {
        let c = load("").unwrap();
        assert!(!c.cluster.enabled());

        let c = load(
            "cluster:\n  node: shield-01\n  listen: '10.0.1.11:9443'\n  \
             tls: { cert: /etc/shield/tls/cluster.pem, key: /etc/shield/tls/cluster.key, ca: /etc/shield/tls/ca.pem }\n  \
             secret_file: /etc/shield/secrets/cluster.key\n  \
             peers:\n    - { name: shield-02, url: 'https://10.0.1.12:9443' }\n  sync_interval: 30s\n",
        )
        .unwrap();
        assert!(c.cluster.enabled());
        assert_eq!(c.cluster.peers[0].name, "shield-02");
        assert_eq!(c.cluster.sync_interval.0.as_secs(), 30);

        for (bad, want) in [
            ("cluster: { peers: [ { name: b, url: 'https://b:9443' } ] }\n", "secret_file"),
            (
                "cluster: { listen: '10.0.1.11:9443', secret_file: /k }\n",
                "cluster.tls",
            ),
            (
                "cluster: { secret_file: /k, peers: [ { name: b, url: 'http://10.0.0.2:9443' } ] }\n",
                "must be https://",
            ),
            (
                "cluster: { node: a, secret_file: /k, peers: [ { name: a, url: 'https://a:9443' } ] }\n",
                "own cluster.node",
            ),
            (
                "cluster: { secret_file: /k, peers: [ { name: b, url: 'https://b:1' }, { name: b, url: 'https://c:1' } ] }\n",
                "listed twice",
            ),
        ] {
            let err = load(bad).unwrap_err().to_string();
            assert!(err.contains(want), "{bad}: {err}");
        }
        // Loopback needs no TLS (tests, a local tunnel).
        load("cluster: { listen: '127.0.0.1:9443', secret_file: /k, peers: [ { name: b, url: 'http://127.0.0.1:9444' } ] }\n").unwrap();
    }

    #[test]
    fn listener_peers_names_and_loopback_urls() {
        let base = "listen: '127.0.0.1:9443', secret_file: /k";
        for (bad, want) in [
            (
                "cluster: { secret_file: /k, peers: [ { name: b, url: 'https://b:1' } ] }\n"
                    .to_string(),
                "cluster.listen",
            ),
            (format!("cluster: {{ {base} }}\n"), "cluster.peers"),
            (
                format!("cluster: {{ {base}, node: 'a b', peers: [ {{ name: b, url: 'https://b:1' }} ] }}\n"),
                "cluster.node must be",
            ),
            (
                format!("cluster: {{ {base}, peers: [ {{ name: b, url: 'http://localhost.example.com:1' }} ] }}\n"),
                "must be https://",
            ),
            (
                format!("cluster: {{ {base}, peers: [ {{ name: b, url: 'http://127.0.0.1@evil:1' }} ] }}\n"),
                "must be https://",
            ),
            (
                format!("cluster: {{ {base}, queue_size: 0, sync_interval: 1s, peers: [ {{ name: b, url: 'https://b:1' }} ] }}\n"),
                "queue_size",
            ),
        ] {
            let err = load(&bad).unwrap_err().to_string();
            assert!(err.contains(want), "{bad}: {err}");
        }
        for ok in [
            "http://localhost:9444",
            "http://LOCALHOST:9444/",
            "http://127.0.0.2:9444",
            "http://[::1]:9444",
        ] {
            load(&format!(
                "cluster: {{ {base}, node: shield-01, peers: [ {{ name: b, url: '{ok}' }} ] }}\n"
            ))
            .unwrap();
        }
        assert!(super::loopback_http("http://[::1]"));
        assert!(!super::loopback_http("https://127.0.0.1:1"));
        assert!(!super::loopback_http("http://10.0.0.1:1"));
    }

    #[test]
    fn usage_sharing_is_on_by_default_and_validated() {
        let base =
            "listen: '127.0.0.1:9443', secret_file: /k, peers: [ { name: b, url: 'https://b:1' } ]";
        let c = load(&format!("cluster: {{ {base} }}\n")).unwrap();
        let s = &c.cluster.share;
        assert!(s.rate_limits && s.quotas && s.risk && s.any());
        assert_eq!((s.interval_ms, s.max_keys), (250, 100_000));
        let c = load(&format!(
            "cluster: {{ {base}, share: {{ rate_limits: false, quotas: false, risk: false, interval_ms: 50, max_keys: 1 }} }}\n"
        ))
        .unwrap();
        assert!(!c.cluster.share.any());
        for (bad, want) in [
            ("share: { interval_ms: 49 }", "cluster.share.interval_ms"),
            ("share: { interval_ms: 10001 }", "cluster.share.interval_ms"),
            ("share: { max_keys: 0 }", "cluster.share.max_keys"),
            ("share: { rate_limit: true }", "unknown field"),
        ] {
            let err = load(&format!("cluster: {{ {base}, {bad} }}\n"))
                .unwrap_err()
                .to_string();
            assert!(err.contains(want), "{bad}: {err}");
        }
        // Not validated while the cluster is off.
        load("cluster: { share: { interval_ms: 1 } }\n").unwrap();
    }
}
