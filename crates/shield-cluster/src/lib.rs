//! Block-state replication between Shield instances (`cluster` section of
//! the configuration): blocks, releases, forgiven principals, strikes and
//! failed authentications are sent to the other instances (the peers), so
//! a client blocked on one instance is blocked on all of them and cannot
//! collect its strikes on one instance at a time. With `cluster.share`
//! (on by default) the instances also share their usage: rate-limit
//! counters, token quotas and cumulative risk scores count what every
//! instance served (see "Shared usage").
//!
//! Entry point: [`start`] (after the block list was restored from the
//! history store). It registers a change hook on the
//! [`shield_block::AutoBlock`], binds the peer listener (`cluster.listen`)
//! and starts one sender and one comparison task per peer. [`check`] runs
//! the same checks without binding (for `shield --check`).
//!
//! # What is shared
//!
//! - **Blocks** (automatic and manual, every scope: all, unauthenticated
//!   IP, key from IP) with their level, absolute expiry, actor and note.
//! - **Releases and forgives**: a release on any instance removes the
//!   block everywhere and resets the principal's strikes, escalation
//!   history and auth failures everywhere.
//! - **Strikes**, with the same (rule, stage) de-duplication as on one
//!   instance, and **failed authentications** (`auth_failure_threshold`):
//!   the threshold is reached after the same number of violations however
//!   the load balancer spreads them. A strike received from a peer is
//!   counted but never blocks by itself: the instance that sees the
//!   violation reaching the threshold blocks, and its block is replicated.
//!
//! Not shared: the history database and the audit chain (see "Shared
//! usage", "What stays per instance"). Peers must run the same
//! `auto_block` settings (thresholds, escalation, window, identity
//! priority, IPv6 prefix): the instance that sees a violation decides with
//! its own.
//!
//! # Protocol (version 1)
//!
//! HTTP/1.1 over TLS (plain HTTP only on loopback) to the peer listener,
//! which serves nothing else:
//!
//! - `POST /cluster/v1/changes`: a batch of at most 256 changes
//!   ([`protocol::ChangesRequest`]: strike, auth failure, block, release,
//!   each with a UUID and the time it happened), applied in order.
//! - `POST /cluster/v1/blocks`: the caller sends the digest of its active
//!   blocks and tombstones; the peer answers `same`, or with its full
//!   lists ([`protocol::BlocksResponse`]), which the caller merges.
//! - `POST /cluster/v1/usage`: usage of the caller since its last
//!   acknowledged request ([`protocol::UsageRequest`], at most 4096
//!   entries); the peer answers with what it applied
//!   ([`protocol::UsageResponse`]).
//! - `POST /cluster/v1/halts`: the caller's halts and release tombstones
//!   with their digest ([`protocol::HaltsRequest`]); the peer merges them
//!   and answers `same`, or with its own lists
//!   ([`protocol::HaltsResponse`]), which the caller merges (see
//!   "Halts").
//!
//! Every request carries the sender's node name, a millisecond timestamp,
//! a random nonce and `HMAC-SHA256(secret, timestamp, nonce, node, method,
//! path, body)`; every response is signed over the request's nonce, the
//! responder's name, the status, the path and the body (see
//! [`protocol::Signer`]). The listener refuses, before using a body: a
//! missing or wrong signature (constant-time comparison), a timestamp more
//! than 30 s away from its clock, a nonce seen before (remembered for
//! 60 s, bounded; when full, requests are refused rather than replays
//! accepted), a sender that is not in `cluster.peers`, a body over 1 MiB,
//! and an address that had 30 refused requests in the last minute (429;
//! at most 4096 addresses are counted at once). Connections are capped
//! (64, 16 per address), handshakes, request heads and bodies must arrive
//! within 10 s and connections close after 5 minutes. The secret is never
//! logged.
//!
//! # Delivery and repair
//!
//! The request path never waits for a peer: a change is pushed into each
//! peer's bounded queue (`cluster.queue_size`; when full the oldest change
//! is dropped and counted) and sent by that peer's sender task, at once
//! while the link is healthy (typically within milliseconds), else with
//! exponential backoff (1 s to 30 s). A change is retried until the peer
//! acknowledged it; a change the peer applied but whose answer was lost is
//! sent again and ignored there (change ids are remembered).
//!
//! Every `cluster.sync_interval` (and right after a peer becomes reachable
//! again, and shortly after start) each instance compares its block list
//! with each peer's and merges what differs, so a dropped or lost change,
//! a full queue or a restart converges within one interval. Only blocks
//! and releases are repaired this way; strikes and auth failures that were
//! lost are not (they only delay a block).
//!
//! # Ordering, releases and clocks
//!
//! Every block version carries the time it was applied (milliseconds);
//! the most recent version of a key wins, on every instance. A release
//! leaves a tombstone (the principal and the time): it removes the
//! versions it is not older than, and an equal or older version is never
//! adopted again, so a peer that was down during a release cannot bring
//! the block back, through its queue or through the comparison; it drops
//! its own copy at its first comparison. A block applied after a release
//! is always newer than the release (its version is bumped past it), also
//! when the release was stamped by an instance whose clock runs ahead.
//! Tombstones are kept for 30 days (and rebuilt from `block_history` at
//! start): an instance that was stopped for longer may bring back a block
//! that was released meanwhile; release it again there.
//!
//! Expiry times are absolute: clocks must agree within 30 s (NTP);
//! messages from a peer whose clock is further off are refused (counted,
//! `last_error` / the peer's `rejected` counter says why). A block version,
//! release or tombstone stamped more than 5 minutes ahead of the receiving
//! instance's clock (made while the peer's clock was wrong, then kept in
//! its list) is refused too, in pushed changes (`invalid`) and in the
//! comparison (skipped, logged): as the most recent version it would
//! outrank every later change of that principal. Within that
//! window, two changes of the same principal made on different instances
//! closer together than their clock difference may be ordered either way
//! (the later one by the clocks wins).
//!
//! # Guarantees and limits
//!
//! - Eventually consistent, not linearizable: while a link is down or
//!   slow, an instance may serve a client that another instance has just
//!   blocked (until the queue delivers or the next comparison).
//! - Two violations reaching the threshold on two instances at the same
//!   moment may produce two blocks (both converge to the most recent
//!   version, and the escalation history counts one), and two
//!   `principal.quarantined` alerts. Strikes that arrive after the
//!   threshold-crossing violation (replication latency) are counted at the
//!   next violation, so a block can come one violation later than on a
//!   single instance when the violations land on different instances
//!   within milliseconds of each other.
//! - On a partition each side keeps enforcing what it knows and keeps
//!   accepting local blocks and releases; both sides converge when the
//!   link returns (most recent version / tombstone wins).
//! - Changes still queued when an instance stops are lost; the peers
//!   repair the blocks and releases among them at their next comparison
//!   with it once it is back (strikes and auth failures are not repaired).
//!
//! # Records and alerts
//!
//! A replicated block or release is written to the receiving instance's
//! block history with the actor `peer:<node>` and the originating actor in
//! the note (`alice: reason`, `auto: <rule>`), survives a restart like a
//! local block, and is logged at WARN / INFO. The receiving instance does
//! not publish a `principal.quarantined` / `principal.released` event: the
//! originating instance already did. Kernel drop (`auto_block.kernel_drop`)
//! applies to replicated blocks with the receiver's own rules (all-scope
//! IP blocks at `after_level` or indefinite, not exempt), using the
//! originating instance's decision about the evidence (direct attack from
//! the TCP peer, or a manual block).
//!
//! # Halts (kill switch)
//!
//! Once the binary attaches the kill switch ([`Cluster::share_halts`]),
//! every halt and release (`shield halt`, the admin API, the circuit
//! breaker) is exchanged with every peer at once, and the lists are
//! compared every `sync_interval`, right after a peer becomes reachable
//! again and shortly after start, so an instance that starts or comes back
//! while a halt is in effect takes it within seconds. A halt taken from a
//! peer is passed on to the other peers (not back to the sender), which
//! also covers a link that is down between two of three instances.
//!
//! Ordering is the one of blocks: each halt carries the time it was
//! engaged, the most recent version of a target wins (equal times: the
//! stricter, then the longer), and a release leaves a tombstone that
//! older versions cannot undo. Expiry times are absolute; every instance
//! ends an expired halt by itself. Halts and tombstones stamped more than
//! 5 minutes ahead of the receiver's clock are refused like unreadable
//! ones. The fail-safe halt (a halt record that could not be read or
//! verified at startup) stays on its instance: the damage is local.
//! A peer without the halt exchange (an older version) answers 404; it is
//! counted (`halt_failed`, `halt_last_error`) and retried every
//! `sync_interval`, without marking the link down.
//!
//! # Trust model
//!
//! Any holder of the shared secret can block or unblock any principal,
//! and halt or resume the service or any principal, on every instance, and can claim to be any peer: protect the secret file
//! like the history keys (it is refused when writable by group / others).
//! TLS (peers verify the listener's certificate against `cluster.tls.ca`,
//! else the operating system's trust store) protects confidentiality and
//! the connection; the HMAC authenticates each message on top of it.
//!
//! # Shared usage
//!
//! `cluster.share` (`rate_limits`, `quotas`, `risk`, each on by default)
//! makes the limits that count a client's usage count it on every
//! instance. The request path never waits for a peer: it decides with
//! what this instance knows (its own usage and what the peers reported so
//! far) and records its own usage in memory (`shield_proxy::share`, one
//! short lock). Every `cluster.share.interval_ms` (default 250 ms) that
//! usage is handed to every peer's backlog and sent to the peer by that
//! peer's usage sender, a task apart from the block-change sender so a
//! burst of usage never delays a block.
//!
//! ## What is sent
//!
//! Deltas, never the full state and never per request:
//!
//! - **Rate limits**: per bucket (limiter and key: IP or IPv6 prefix,
//!   key, (key, user), (key, JWT user), JWT organisation) the number of
//!   requests `n` served since the last report and their *virtual arrival
//!   time* `v`, the GCRA theoretical arrival time of a bucket that saw
//!   only them, sent relative to the moment of sending (no wall clock
//!   involved). The receiver moves its bucket to `max(TAT + n * cell, v)`:
//!   exactly the arrival time the bucket would have had, had it served
//!   those requests after its own. A bucket's debt is capped at every
//!   instance using its full burst (`instances * burst * cell` ahead), so
//!   a wrong report cannot lock a client out for longer.
//! - **Token quotas**: per quota bucket and UTC day, the tokens settled
//!   (the upstream's `usage.total_tokens`, or the full reservation). The
//!   receiver adds them to the day's counter when the day is today there
//!   and to the month's counter when it is the same month, and persists
//!   them with its own (`inbound.quota.persist`). Reservations in flight
//!   stay local. One entry counts at most the largest budget configured
//!   on the receiver times the number of instances (and never more than
//!   [`protocol::MAX_TOKENS`], which the sender sums up to and the
//!   receiver refuses beyond); the excess is counted as refused, and
//!   peers never raise a counter above that cap.
//! - **Risk scores**: per principal, the contribution counted, its age
//!   (decayed by the receiver with its `inbound.risk.window`) and the
//!   fingerprints of the content counted. The receiver adds it and trips
//!   the principal when the sum reaches `block_threshold`; when every
//!   fingerprint was already counted there (the client sent the same
//!   content to both instances) it adds nothing. Oracle fingerprints of
//!   blocked prompts stay per instance.
//!
//! Usage of one key reported several times while a peer is slow or
//! unreachable is merged in the peer's backlog (rate entries with the
//! GCRA fold, tokens summed, risk decayed and summed), so the backlog
//! grows with the number of distinct keys, not with time. Rate entries
//! whose virtual arrival time lies more than 60 s in the past carry no
//! usage that still matters and are pruned (by the sender, and refused by
//! the receiver); tokens are kept until delivered.
//!
//! ## Consistency and the overshoot bound
//!
//! Eventually consistent. An instance admits a request on the usage it
//! knows; the usage the other instances served within the last
//! `d = interval_ms + link latency` (plus the retry back-off while a link
//! fails) is not known yet. With `N` instances, over any period:
//!
//! - **Rate limits**: combined admitted requests <= what one instance
//!   would admit + `(N - 1) * (burst + rate * d)`. The `burst` term is
//!   every instance spending a full bucket at the same moment; it is
//!   repaid (the buckets go into debt), so over longer periods the
//!   combined rate converges to the configured rate. Defaults (250 ms,
//!   two instances, 600 rpm, burst 600): at most one burst plus about 3
//!   requests on top.
//! - **Token quotas**: combined charges <= budget + the tokens the other
//!   instances settled within `d` + the reservations in flight on them at
//!   that moment (each at most `input estimate + max_tokens * n`).
//! - **Risk scores**: a principal trips on an instance at most `d` after
//!   the combined score crossed `block_threshold` (one or a few more
//!   requests than on a single instance).
//!
//! ## Peers down, partitions
//!
//! Local limits always apply: an instance that hears nothing from its
//! peers enforces every limit on its own usage and what it received
//! before (never fail-open). During a partition each side enforces its
//! own combined count, so the client can use each side's allowance (with
//! two sides: up to twice the limit while it lasts). The usage each side
//! kept for the other is delivered when the link returns (within
//! `max_keys` keys per kind and peer; rate usage older than 60 s is
//! dropped as stale), and the counters converge; a client that used both
//! sides then waits for the debt, at most every instance's full burst. A
//! restarted instance loses the usage it had not sent yet (at most one
//! interval) and the rate buckets it held (they are not persisted); quota
//! counters and risk scores come back from its state files, with what it
//! had received.
//!
//! ## Replays, retries and ordering
//!
//! Usage requests are signed and checked like every other message
//! (HMAC, timestamp window, single-use nonce, known sender): a recorded
//! request cannot be replayed. A request whose answer was lost is sent
//! again; it carries the sender's `boot` (random per process start) and a
//! sequence number that grows by one per new request to that peer, and
//! the receiver applies a `(boot, seq)` only when it is newer than the
//! last it applied from that peer, so a retry is acknowledged without
//! being counted twice. One request per peer is in flight at a time, in
//! order. Usage is additive, so later requests never undo earlier ones;
//! the rate fold treats a peer's requests as served after this instance's
//! own, which can only charge a little more (at most the requests of one
//! interval `d`), never less.
//!
//! ## Memory
//!
//! Bounded by `cluster.share.max_keys` (default 100 000): distinct keys of
//! each kind waiting to be handed over, per peer backlog, and keys a peer
//! may add to this instance's rate-limit and quota tables. Beyond it the
//! usage of new keys is dropped and counted (`dropped`, `usage_dropped`,
//! `usage_refused`), which can only make the combined count lower (an
//! overshoot), never a local limit weaker. Risk principals added by peers
//! count against `inbound.risk.max_principals` like local ones, but never
//! push a local one out: when the table has no room, a peer's
//! contribution for a principal new there is dropped and counted.
//!
//! ## Status and metrics
//!
//! `/admin/status` `cluster.share` (`running`, the kinds shared, `pending`
//! keys, local `dropped`, peers' entries `applied` / `refused`) and per
//! peer `usage_backlog`, `usage_sent`, `usage_dropped`, `usage_failed`,
//! `usage_last_error`, `usage_received`, `usage_refused`.
//!
//! ## Requirements
//!
//! Every instance must run the same `inbound.rate_limit`, `inbound.quota`
//! and `inbound.risk` settings (and `inbound.thresholds`): the receiver
//! applies a peer's usage with its own rates, budgets and decay. The
//! risk fingerprints are compared only between instances of the same
//! Shield version.
//!
//! ## What stays per instance
//!
//! The history database and the audit chain. Their value is tamper
//! evidence: each instance's chain is signed with that host's keys and
//! verified on that host, and merging another host's records into it
//! would make the chain attest to events this host never saw. The SIEM
//! (`siem`) is the shared copy: every instance forwards its records there
//! with its node name. Responses API state, inspection caches and admin
//! sessions stay per instance too.
//!
//! ## Peer discovery
//!
//! Peers are a static list (`cluster.peers`, node name and URL). Discovery
//! through DNS (SRV / A records re-resolved periodically) is not offered:
//! a peer's node name is its identity in every signed message and record,
//! and a name taken from DNS would let whoever controls the zone add a
//! sender the configuration never named; the shared secret alone would
//! still authenticate it, but the list of who may report usage and blocks
//! would no longer be reviewable in the configuration.
//!
//! # Optional component
//!
//! [`start`] fails only for problems no retry can fix (unreadable secret,
//! certificate problem, bind error, invalid node name); the binary reports
//! the error and keeps serving without replication. An unreachable peer is
//! not an error: its sender keeps retrying.
#![forbid(unsafe_code)]

mod peer;
pub mod protocol;
mod queue;
mod server;
mod setup;
mod supervise;
pub mod usage;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use shield_block::halt::{HaltBoard, HaltChange, HaltChangeKind};
use shield_block::{AutoBlock, Change, ChangeHookId};
use shield_config::{ClusterConfig, ClusterShareConfig};
use shield_core::datetime::UtcDateTime;
use tokio::sync::{watch, Mutex};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::peer::{Link, Peer};
use crate::protocol::Signer;
use crate::server::Server;
pub use crate::usage::{RateUsage, RiskUsage, TokenUsage, Usage, UsageApplied, UsageExchange};

/// What the binary knows and the `cluster` section does not.
#[derive(Debug, Clone)]
pub struct ClusterOptions {
    /// `notify.node`: the node name when `cluster.node` is unset.
    pub node: Option<String>,
    /// Product version (`User-Agent` of the senders).
    pub version: String,
    /// Retry, timeout and first-comparison delays.
    pub timing: Timing,
}

impl Default for ClusterOptions {
    fn default() -> Self {
        Self {
            node: None,
            version: env!("CARGO_PKG_VERSION").to_string(),
            timing: Timing::default(),
        }
    }
}

/// Delays of the senders and the comparison task. The defaults suit
/// production; tests shorten them.
#[derive(Debug, Clone)]
pub struct Timing {
    /// First delay after a failed send (doubled up to `retry_max`).
    pub retry_min: Duration,
    pub retry_max: Duration,
    /// First comparison after start; `None` = after `sync_interval`.
    pub initial_sync: Option<Duration>,
    pub connect_timeout: Duration,
    /// One request, response included.
    pub request_timeout: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            retry_min: Duration::from_secs(1),
            retry_max: Duration::from_secs(30),
            initial_sync: Some(Duration::from_secs(2)),
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(30),
        }
    }
}

/// Why replication could not be started. Every case is one that no retry
/// can fix; an unreachable peer is not among them.
#[derive(Debug, thiserror::Error)]
pub enum ClusterError {
    /// The `cluster` section is incomplete (normally caught by the
    /// configuration validation).
    #[error("cluster: {0}")]
    Config(String),
    /// No usable node name.
    #[error("cluster.node: {0}")]
    Node(String),
    /// `cluster.secret_file` cannot be used (never contains the secret).
    #[error("cluster.secret_file: {0}")]
    Secret(String),
    /// Certificate, key or CA bundle cannot be used.
    #[error("cluster.tls: {0}")]
    Tls(String),
    /// A peer entry cannot be used.
    #[error("cluster.peers {name}: {message}")]
    Peer { name: String, message: String },
    /// The listener cannot be bound.
    #[error("cluster.listen {addr}: {error}")]
    Bind { addr: SocketAddr, error: String },
}

/// Counters and state of one peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerStats {
    /// `cluster.peers[].name`.
    pub name: String,
    pub url: String,
    /// The last request to the peer (send or comparison) succeeded.
    pub connected: bool,
    /// Changes waiting to be sent (including the batch being sent).
    pub queued: usize,
    /// Changes the peer acknowledged.
    pub sent: u64,
    /// Changes dropped because the queue was full (repaired by the next
    /// comparison when they were blocks or releases).
    pub dropped: u64,
    /// Failed requests (send or comparison).
    pub failed: u64,
    /// The latest failure (short, no secrets).
    pub last_error: Option<String>,
    /// The last successful comparison.
    pub last_sync: Option<UtcDateTime>,
    /// Changes received from this peer that changed the state here.
    pub received: u64,
    /// Changes received from this peer that were already known here (a
    /// comparison applied them first, or a newer version is known).
    pub stale: u64,
    /// Restarts of this peer's sender and comparison tasks after a panic
    /// (`last_error` names the latest).
    pub restarts: u64,
    /// Block versions adopted from this peer by comparisons.
    pub adopted: u64,
    /// Local blocks removed by this peer's tombstones in comparisons.
    pub released: u64,
    /// Shared usage (`cluster.share`): entries waiting to be sent to this
    /// peer (merged per key), acknowledged, dropped (backlog full at
    /// `cluster.share.max_keys`, or refused by the peer for good), failed
    /// requests and the latest failure.
    pub usage_backlog: usize,
    pub usage_sent: u64,
    pub usage_dropped: u64,
    pub usage_failed: u64,
    pub usage_last_error: Option<String>,
    /// Usage entries received from this peer and applied here, and those
    /// not taken (kind not shared here, table full, unreadable).
    pub usage_received: u64,
    pub usage_refused: u64,
    /// Halt changes taken from this peer, failed halt exchanges and the
    /// latest failure ([`Cluster::share_halts`]).
    pub halts_received: u64,
    pub halt_failed: u64,
    pub halt_last_error: Option<String>,
}

/// State of the replication, for status / metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterStats {
    /// This instance's node name.
    pub node: String,
    /// The address the peer listener is bound to.
    pub listen: Option<SocketAddr>,
    /// The listener serves TLS.
    pub tls: bool,
    /// Requests the listener refused (signature, timestamp, nonce, sender,
    /// size, throttling, unreadable body).
    pub rejected: u64,
    /// The latest refusal reason and address.
    pub last_rejection: Option<String>,
    /// Restarts of the peer listener after a panic, and the latest reason.
    pub listener_restarts: u64,
    pub listener_error: Option<String>,
    /// Usage sharing is running ([`Cluster::share_usage`] was called and
    /// `cluster.share` shares something).
    pub sharing: bool,
    pub peers: Vec<PeerStats>,
}

/// Debug builds only: a background task [`Cluster::panic_for_tests`] makes
/// panic.
#[doc(hidden)]
#[cfg(debug_assertions)]
#[derive(Debug, Clone)]
pub enum TestPanic {
    /// The listener, at its next connection.
    Listener,
    /// The sender to this peer, before its next request.
    Sender(String),
    /// The comparison with this peer, before its next run.
    Comparison(String),
}

/// Handle of the running replication. Cheap to clone; dropping the last
/// handle without [`Cluster::shutdown`] stops it too (after a short
/// flush).
#[derive(Clone)]
pub struct Cluster {
    inner: Arc<Inner>,
}

struct Inner {
    node: String,
    listen: Option<SocketAddr>,
    tls: bool,
    share: ClusterShareConfig,
    link: Arc<Link>,
    stop_rx: watch::Receiver<Option<Instant>>,
    peers: Vec<Arc<Peer>>,
    server: Arc<Server>,
    blocks: Arc<AutoBlock>,
    hook: ChangeHookId,
    stop: watch::Sender<Option<Instant>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.blocks.remove_change_hook(self.hook);
    }
}

/// Checks everything [`start`] can fail on (secret file, TLS files, peer
/// URLs, `cluster.node` when set) without binding or connecting, so
/// `shield --check` reports what a start would do. `Ok` when the section
/// is off. The fallback node name (`notify.node`, the host name) is only
/// checked by [`start`].
pub fn check(cfg: &ClusterConfig) -> Result<(), ClusterError> {
    if !cfg.enabled() {
        return Ok(());
    }
    if cfg.node.is_some() {
        setup::node_name(cfg, None)?;
    }
    setup::plan_common(cfg).map(|_| ())
}

/// Starts replication: `Ok(None)` when the `cluster` section is off. Call
/// it inside the tokio runtime after [`AutoBlock::restore`] (so the first
/// comparison offers the restored blocks); it rebuilds the release
/// tombstones from the history store itself
/// ([`AutoBlock::restore_tombstones`]).
pub async fn start(
    cfg: &ClusterConfig,
    opts: ClusterOptions,
    blocks: Arc<AutoBlock>,
) -> Result<Option<Cluster>, ClusterError> {
    if !cfg.enabled() {
        return Ok(None);
    }
    let addr = cfg
        .listen
        .ok_or_else(|| ClusterError::Config("cluster.listen is not set".into()))?;
    // Everything that can fail on files is checked before binding.
    setup::node_name(cfg, opts.node.as_deref())?;
    setup::plan_common(cfg)?;
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| ClusterError::Bind {
            addr,
            error: e.to_string(),
        })?;
    start_with_listener(cfg, opts, blocks, listener)
        .await
        .map(Some)
}

/// [`start`] on a listener the caller bound (tests bind port 0 first so
/// every instance knows the others' addresses; `cluster.listen` is then
/// only used for the loopback / TLS rule).
pub async fn start_with_listener(
    cfg: &ClusterConfig,
    opts: ClusterOptions,
    blocks: Arc<AutoBlock>,
    listener: tokio::net::TcpListener,
) -> Result<Cluster, ClusterError> {
    let node = setup::node_name(cfg, opts.node.as_deref())?;
    let common = setup::plan_common(cfg)?;
    let local = server::local_addr(&listener);
    if let Some(addr) = local {
        if !addr.ip().is_loopback() && common.acceptor.is_none() {
            return Err(ClusterError::Config(format!(
                "cluster.listen {addr} is not loopback: cluster.tls (cert, key) is required"
            )));
        }
    }
    let client = setup::http_client(
        common.client_tls,
        &opts.version,
        opts.timing.connect_timeout,
        opts.timing.request_timeout,
    )?;
    // Releases a stopped peer may have missed must survive this restart.
    match blocks.restore_tombstones().await {
        Ok(0) => {}
        Ok(n) => tracing::info!(
            tombstones = n,
            "restored release tombstones for cluster replication"
        ),
        Err(e) => {
            tracing::warn!(error = %e, "cannot restore release tombstones from the history store; a peer that missed a release while stopped may bring that block back")
        }
    }

    let signer = Signer::new(common.secret);
    let peers: Vec<Arc<Peer>> = common
        .peers
        .iter()
        .map(|p| {
            Arc::new(Peer::new(
                p.name.clone(),
                p.url.clone(),
                cfg.queue_size,
                cfg.share.max_keys,
            ))
        })
        .collect();
    let link = Arc::new(Link {
        node: node.clone(),
        signer: signer.clone(),
        client,
        blocks: blocks.clone(),
        timing: opts.timing.clone(),
        sync_interval: cfg.sync_interval.0.max(Duration::from_millis(50)),
    });
    let by_name: HashMap<String, Arc<Peer>> =
        peers.iter().map(|p| (p.name.clone(), p.clone())).collect();
    let server = Arc::new(Server::new(
        node.clone(),
        signer,
        blocks.clone(),
        by_name,
        cfg.share.any(),
    ));

    let (stop, stop_rx) = watch::channel(None);
    let mut tasks = Vec::with_capacity(1 + 2 * peers.len());
    let tls = common.acceptor.is_some();
    // Every task is supervised (restarted after a panic, see `supervise`).
    // The listener stays bound while its task restarts.
    let listener = Arc::new(listener);
    let acceptor = common.acceptor;
    tasks.push(tokio::spawn({
        let (server, stop) = (server.clone(), stop_rx.clone());
        let on_panic = {
            let server = server.clone();
            move |why: &str| {
                server.restarts.fetch_add(1, Ordering::Relaxed);
                *server
                    .last_task_error
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) =
                    Some(format!("listener task panicked ({why}); restarted"));
            }
        };
        supervise::supervise(
            "cluster listener".into(),
            stop.clone(),
            move || {
                server::serve(
                    server.clone(),
                    listener.clone(),
                    acceptor.clone(),
                    stop.clone(),
                )
            },
            on_panic,
        )
    }));
    for p in &peers {
        let mut last_head = None;
        tasks.push(tokio::spawn({
            let (link, peer, stop) = (link.clone(), p.clone(), stop_rx.clone());
            let on_panic = {
                let peer = peer.clone();
                move |why: &str| peer.task_panicked(true, why, &mut last_head)
            };
            supervise::supervise(
                format!("cluster sender to {}", p.name),
                stop.clone(),
                move || peer::run_sender(link.clone(), peer.clone(), stop.clone()),
                on_panic,
            )
        }));
        tasks.push(tokio::spawn({
            let (link, peer, stop) = (link.clone(), p.clone(), stop_rx.clone());
            let on_panic = {
                let peer = peer.clone();
                move |why: &str| peer.task_panicked(false, why, &mut None)
            };
            supervise::supervise(
                format!("cluster comparison with {}", p.name),
                stop.clone(),
                move || peer::run_sync(link.clone(), peer.clone(), stop.clone()),
                on_panic,
            )
        }));
    }
    // Registered last: from here on every local change is queued for
    // every peer (the request path only pushes into the queues).
    let targets = peers.clone();
    let hook = blocks.add_change_hook(Arc::new(move |c: &Change| {
        let c = Arc::new(c.clone());
        for p in &targets {
            p.queue.push(c.clone());
        }
    }));
    tracing::info!(
        node = %node,
        listen = ?local,
        tls,
        peers = peers.len(),
        "cluster replication started"
    );
    Ok(Cluster {
        inner: Arc::new(Inner {
            node,
            listen: local,
            tls,
            share: cfg.share.clone(),
            link,
            stop_rx,
            peers,
            server,
            blocks,
            hook,
            stop,
            tasks: Mutex::new(tasks),
        }),
    })
}

impl Cluster {
    /// Node name, listener and per-peer counters, for status / metrics.
    pub fn stats(&self) -> ClusterStats {
        let i = &self.inner;
        ClusterStats {
            node: i.node.clone(),
            listen: i.listen,
            tls: i.tls,
            rejected: i.server.rejected.load(Ordering::Relaxed),
            last_rejection: i
                .server
                .last_rejection
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            listener_restarts: i.server.restarts.load(Ordering::Relaxed),
            listener_error: i
                .server
                .last_task_error
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            sharing: i.server.usage.get().is_some(),
            peers: i.peers.iter().map(|p| p.stats()).collect(),
        }
    }

    /// The shared `cluster.share` settings.
    pub fn share_config(&self) -> &ClusterShareConfig {
        &self.inner.share
    }

    /// Starts sharing usage with the peers through `exchange` (the proxy's
    /// rate limits, quotas and risk scores): every
    /// `cluster.share.interval_ms` the usage recorded since the last time
    /// is handed to every peer's backlog and sent; usage the peers report
    /// is applied through it. Until this is called the listener answers
    /// usage requests with 503 (the peers retry). Returns `false` (and
    /// does nothing) when `cluster.share` shares nothing or it was called
    /// before.
    pub async fn share_usage(&self, exchange: Arc<dyn UsageExchange>) -> bool {
        let i = &self.inner;
        if !i.share.any() || i.server.usage.set(exchange.clone()).is_err() {
            return false;
        }
        // Names this process in its usage requests (random per start).
        let boot = uuid::Uuid::from_bytes(rand::random());
        let interval = Duration::from_millis(i.share.interval_ms.max(1));
        let mut tasks = i.tasks.lock().await;
        tasks.push(tokio::spawn({
            let (peers, stop) = (i.peers.clone(), i.stop_rx.clone());
            let on_panic = {
                let server = i.server.clone();
                move |why: &str| {
                    server.restarts.fetch_add(1, Ordering::Relaxed);
                    *server
                        .last_task_error
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) =
                        Some(format!("usage task panicked ({why}); restarted"));
                }
            };
            supervise::supervise(
                "cluster usage hand-over".into(),
                stop.clone(),
                move || usage::run_flusher(exchange.clone(), peers.clone(), interval, stop.clone()),
                on_panic,
            )
        }));
        for p in &i.peers {
            tasks.push(tokio::spawn({
                let (link, peer, stop) = (i.link.clone(), p.clone(), i.stop_rx.clone());
                let on_panic = {
                    let peer = peer.clone();
                    move |why: &str| {
                        peer.restarts.fetch_add(1, Ordering::Relaxed);
                        *peer
                            .usage_counters
                            .last_error
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) =
                            Some(format!("usage sender task panicked ({why}); restarted"));
                    }
                };
                supervise::supervise(
                    format!("cluster usage sender to {}", p.name),
                    stop.clone(),
                    move || usage::run_usage_sender(link.clone(), peer.clone(), boot, stop.clone()),
                    on_panic,
                )
            }));
        }
        tracing::info!(
            rate_limits = i.share.rate_limits,
            quotas = i.share.quotas,
            risk = i.share.risk,
            interval_ms = i.share.interval_ms,
            "cluster usage sharing started"
        );
        true
    }

    /// Replicates the kill switch `board` with the peers (see "Halts"):
    /// answers the peers' halt exchanges (until this is called the
    /// listener answers them with 503 and the peers retry), sends every
    /// halt and release made here or taken from a peer to the other peers
    /// at once, and compares the lists every `sync_interval`. Returns
    /// `false` (and does nothing) when it was called before.
    pub async fn share_halts(&self, board: Arc<HaltBoard>) -> bool {
        let i = &self.inner;
        if i.server.halts.set(board.clone()).is_err() {
            return false;
        }
        // Weak: the hook stays on the board after the cluster stops.
        let peers: Vec<std::sync::Weak<Peer>> = i.peers.iter().map(Arc::downgrade).collect();
        board.add_hook(Arc::new(move |c: &HaltChange| {
            // Every instance ends an expired halt by itself.
            if c.kind == HaltChangeKind::Expired {
                return;
            }
            for p in peers.iter().filter_map(std::sync::Weak::upgrade) {
                if c.remote.as_deref() != Some(p.name.as_str()) {
                    p.halt_now.notify_one();
                }
            }
        }));
        let mut tasks = i.tasks.lock().await;
        for p in &i.peers {
            tasks.push(tokio::spawn({
                let (link, peer, stop) = (i.link.clone(), p.clone(), i.stop_rx.clone());
                let board = board.clone();
                let on_panic = {
                    let peer = peer.clone();
                    move |why: &str| {
                        peer.restarts.fetch_add(1, Ordering::Relaxed);
                        peer.halt_down(&format!("halt exchange task panicked ({why}); restarted"));
                    }
                };
                supervise::supervise(
                    format!("cluster halt exchange with {}", p.name),
                    stop.clone(),
                    move || {
                        peer::run_halts(link.clone(), peer.clone(), board.clone(), stop.clone())
                    },
                    on_panic,
                )
            }));
        }
        tracing::info!(peers = i.peers.len(), "cluster halt replication started");
        true
    }

    /// Debug builds only: makes one background task panic (supervision
    /// tests).
    #[doc(hidden)]
    #[cfg(debug_assertions)]
    pub fn panic_for_tests(&self, task: TestPanic) {
        let peer = |name: &str| {
            self.inner
                .peers
                .iter()
                .find(|p| p.name == name)
                .cloned()
                .expect("no such peer")
        };
        match task {
            TestPanic::Listener => self
                .inner
                .server
                .panic_listener
                .store(true, Ordering::Relaxed),
            TestPanic::Sender(name) => peer(&name).panic_sender.store(true, Ordering::Relaxed),
            TestPanic::Comparison(name) => peer(&name).panic_sync.store(true, Ordering::Relaxed),
        }
    }

    /// Stops queuing new changes, closes the listener, sends what is still
    /// queued for at most `budget`, then stops the tasks. Changes that
    /// could not be sent are logged (the peers repair blocks and releases
    /// at their next comparison with this instance).
    pub async fn shutdown(&self, budget: Duration) {
        self.inner.blocks.remove_change_hook(self.inner.hook);
        let now = Instant::now();
        let deadline = now
            .checked_add(budget)
            .unwrap_or_else(|| now + Duration::from_secs(3600));
        self.inner.stop.send_if_modified(|stop| {
            let sooner = stop.is_none_or(|current| deadline < current);
            if sooner {
                *stop = Some(deadline);
            }
            sooner
        });
        let mut tasks = self.inner.tasks.lock().await;
        for mut task in tasks.drain(..) {
            let grace = deadline + Duration::from_millis(250);
            if tokio::time::timeout_at(grace, &mut task).await.is_err() {
                task.abort();
                // Until the aborted task is gone it may still hold the
                // listener's address: return only after that (bounded).
                let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
            }
        }
    }
}

impl std::fmt::Debug for Cluster {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cluster")
            .field("stats", &self.stats())
            .finish()
    }
}
