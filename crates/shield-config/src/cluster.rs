//! `cluster` section: several Shield instances behind one load balancer
//! share their block state. A block, a release, a forgiven principal and
//! the violations that lead to an automatic block are sent to the other
//! instances (the peers), so a client that is blocked on one instance is
//! blocked on all of them and cannot collect its strikes on one instance
//! at a time.
//!
//! What is not shared: rate-limit counters, token quotas, the history
//! database and the audit chain stay per instance.
//!
//! Field names below are a contract: add fields freely, do not rename or
//! remove them.

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::duration::DurationSpec;

/// Block-state replication between Shield instances (`cluster`). No peer
/// and no listener = off.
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
    /// least 32 bytes, mode 0600). Every message between peers is
    /// authenticated with it (HMAC-SHA256 over a timestamp, a nonce and
    /// the body); a message with a wrong or missing signature, an old
    /// timestamp or a repeated nonce is refused.
    #[serde(default)]
    pub secret_file: Option<PathBuf>,
    /// The other instances.
    #[serde(default)]
    pub peers: Vec<ClusterPeer>,
    /// How often an instance compares its active blocks with each peer's,
    /// to repair what a lost message or a restart left out.
    #[serde(default = "d_sync_interval")]
    pub sync_interval: DurationSpec,
    /// Changes kept per peer while it is unreachable. When the queue is
    /// full the oldest change is dropped and counted; the next full
    /// comparison repairs it. Must be > 0.
    #[serde(default = "d_queue_size")]
    pub queue_size: usize,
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
        }
    }
}

impl ClusterConfig {
    /// Replication is configured (a listener or at least one peer).
    pub fn enabled(&self) -> bool {
        self.listen.is_some() || !self.peers.is_empty()
    }
}

fn d_sync_interval() -> DurationSpec {
    DurationSpec(std::time::Duration::from_secs(60))
}
fn d_queue_size() -> usize {
    10_000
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
        let name_ok = !p.name.is_empty()
            && p.name.len() <= 64
            && p.name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
        if !name_ok {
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
        let loopback_http = p.url.starts_with("http://127.0.0.1")
            || p.url.starts_with("http://localhost")
            || p.url.starts_with("http://[::1]");
        if !(p.url.starts_with("https://") || loopback_http) {
            errors.push(format!(
                "cluster.peers[{i}].url must be https:// (http:// only for loopback): {:?}",
                p.url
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
}
