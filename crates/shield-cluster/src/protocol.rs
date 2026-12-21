//! The wire protocol between peers (version 1): JSON bodies, HMAC-SHA256
//! signed requests and responses. Public so tools and tests can speak it;
//! the crate docs describe the protocol.

use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shield_block::halt::{HaltOrigin, HaltRecord, HaltSnapshot, HaltTombstone};
use shield_block::{
    BlockKey, BlockRecord, Change, ChangeKind, ReplicationSnapshot, StrikeRule, Tombstone,
};
use shield_core::datetime::{self, UtcDateTime};
use shield_core::{HaltScope, HaltTarget, Principal, Stage};
use uuid::Uuid;

/// Protocol version carried in every body (`v`).
pub const VERSION: u32 = 1;
/// Changes pushed by a peer (`POST`, [`ChangesRequest`] → [`ChangesResponse`]).
pub const CHANGES_PATH: &str = "/cluster/v1/changes";
/// Periodic comparison (`POST`, [`BlocksRequest`] → [`BlocksResponse`]).
pub const BLOCKS_PATH: &str = "/cluster/v1/blocks";
/// Usage shared between instances (`POST`, [`UsageRequest`] →
/// [`UsageResponse`]).
pub const USAGE_PATH: &str = "/cluster/v1/usage";
/// The kill switch: halts and their releases (`POST`, [`HaltsRequest`] →
/// [`HaltsResponse`]).
pub const HALTS_PATH: &str = "/cluster/v1/halts";

/// The sender's `cluster.node` name.
pub const HEADER_NODE: &str = "x-shield-cluster-node";
/// Unix time of the message in milliseconds.
pub const HEADER_TIMESTAMP: &str = "x-shield-cluster-timestamp";
/// 32 lowercase hex characters, never reused (a response repeats the
/// request's nonce in its signature).
pub const HEADER_NONCE: &str = "x-shield-cluster-nonce";
/// `v1=<hex HMAC-SHA256>`.
pub const HEADER_SIGNATURE: &str = "x-shield-cluster-signature";

/// Largest request body the listener reads.
pub const MAX_REQUEST_BODY: usize = 1024 * 1024;
/// Largest response body a sender reads (a full block list).
pub const MAX_RESPONSE_BODY: usize = 64 * 1024 * 1024;
/// Most changes per request.
pub const MAX_BATCH: usize = 256;
/// A message whose timestamp differs from the receiver's clock by more is
/// refused: the clocks of the instances must agree within this (NTP).
pub const MAX_SKEW: Duration = Duration::from_secs(30);
/// How far ahead of the receiver's clock a block version (`since`), a
/// release or a tombstone may be stamped. Messages are only accepted from
/// clocks within [`MAX_SKEW`], and a version is bumped past an older one by
/// a millisecond at a time, so a time further ahead was made by a clock
/// that was wrong at the time: as the most recent version it would outrank
/// every later change of the principal (a release would shut out later
/// blocks, a block could not be replaced and would last until the wrong
/// clock's expiry). Such entries are refused like unreadable ones.
pub const MAX_VERSION_AHEAD: Duration = Duration::from_secs(300);
/// Most (rule, stage) pairs per strike.
const MAX_RULES: usize = 64;
/// Longest rule id / actor / note accepted (bytes).
const MAX_FIELD: usize = 1024;

/// Longest node name.
pub const MAX_NODE_NAME: usize = 64;

/// `true` for a valid node name: 1..=64 characters of `[A-Za-z0-9._-]`
/// (the same rule as `cluster.peers[].name`).
pub fn valid_node_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NODE_NAME
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn valid_nonce(nonce: &str) -> bool {
    nonce.len() == 32
        && nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Unix time in milliseconds from the system clock.
pub fn unix_ms_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// A fresh nonce (16 bytes from the OS-seeded thread RNG, hex).
pub fn new_nonce() -> String {
    use rand::Rng as _;
    let mut b = [0u8; 16];
    rand::rng().fill_bytes(&mut b);
    hex::encode(b)
}

/// The shared secret of the cluster, used as the HMAC-SHA256 key. Never
/// printed.
#[derive(Clone)]
pub struct Secret(Vec<u8>);

impl Secret {
    /// At least 32 bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, String> {
        if bytes.len() < 32 {
            return Err(format!(
                "the cluster secret is {} bytes long; at least 32 are required",
                bytes.len()
            ));
        }
        Ok(Self(bytes))
    }

    fn mac(&self) -> Hmac<Sha256> {
        <Hmac<Sha256> as KeyInit>::new_from_slice(&self.0).expect("HMAC accepts any key length")
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// Header values of a signed request or response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    pub node: String,
    pub timestamp_ms: i64,
    pub nonce: String,
    /// `v1=<hex>`.
    pub signature: String,
}

/// Why a signed message was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// A header is missing or malformed.
    Malformed,
    /// The node name is not a configured peer (or is this instance).
    UnknownSender,
    /// The timestamp is outside [`MAX_SKEW`] of the receiver's clock.
    Timestamp,
    /// The signature does not verify.
    Signature,
}

impl AuthError {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthError::Malformed => "missing or malformed authentication headers",
            AuthError::UnknownSender => "unknown sender",
            AuthError::Timestamp => "timestamp outside the allowed clock skew",
            AuthError::Signature => "bad signature",
        }
    }
}

const REQUEST_CONTEXT: &[u8] = b"shield-cluster-v1-request\n";
const RESPONSE_CONTEXT: &[u8] = b"shield-cluster-v1-response\n";

/// Signs and verifies messages with the shared secret.
///
/// Request: HMAC-SHA256 over `shield-cluster-v1-request\n`, then
/// `timestamp\nnonce\nnode\nMETHOD\npath\n` and the body. Response:
/// `shield-cluster-v1-response\n`, then
/// `timestamp\nrequest-nonce\nresponder-node\nstatus\npath\n` and the body
/// (bound to the request it answers). Every field before the body is
/// newline-free (validated), so the layout is unambiguous.
#[derive(Debug, Clone)]
pub struct Signer {
    secret: Secret,
}

impl Signer {
    pub fn new(secret: Secret) -> Self {
        Self { secret }
    }

    fn mac_request(
        &self,
        ts: i64,
        nonce: &str,
        node: &str,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Hmac<Sha256> {
        let mut m = self.secret.mac();
        m.update(REQUEST_CONTEXT);
        m.update(format!("{ts}\n{nonce}\n{node}\n{method}\n{path}\n").as_bytes());
        m.update(body);
        m
    }

    fn mac_response(
        &self,
        ts: i64,
        nonce: &str,
        node: &str,
        status: u16,
        path: &str,
        body: &[u8],
    ) -> Hmac<Sha256> {
        let mut m = self.secret.mac();
        m.update(RESPONSE_CONTEXT);
        m.update(format!("{ts}\n{nonce}\n{node}\n{status}\n{path}\n").as_bytes());
        m.update(body);
        m
    }

    /// Signs a request from `node` with a fresh nonce and the current time.
    pub fn sign_request(&self, node: &str, method: &str, path: &str, body: &[u8]) -> Signed {
        let (ts, nonce) = (unix_ms_now(), new_nonce());
        self.sign_request_with(node, ts, nonce, method, path, body)
    }

    /// Signs a request with a given timestamp and nonce (tests, tools).
    pub fn sign_request_with(
        &self,
        node: &str,
        timestamp_ms: i64,
        nonce: String,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Signed {
        let mac = self.mac_request(timestamp_ms, &nonce, node, method, path, body);
        Signed {
            node: node.to_string(),
            timestamp_ms,
            nonce,
            signature: format!("v1={}", hex::encode(mac.finalize().into_bytes())),
        }
    }

    /// Signs a response of `node` to the request that carried `nonce`.
    pub fn sign_response(
        &self,
        node: &str,
        nonce: &str,
        status: u16,
        path: &str,
        body: &[u8],
    ) -> Signed {
        let ts = unix_ms_now();
        let mac = self.mac_response(ts, nonce, node, status, path, body);
        Signed {
            node: node.to_string(),
            timestamp_ms: ts,
            nonce: nonce.to_string(),
            signature: format!("v1={}", hex::encode(mac.finalize().into_bytes())),
        }
    }

    /// Checks the format, the timestamp window and the signature (constant
    /// time) of a request. The caller checks the sender name and the
    /// nonce.
    pub fn verify_request(
        &self,
        s: &Signed,
        method: &str,
        path: &str,
        body: &[u8],
        now_ms: i64,
    ) -> Result<(), AuthError> {
        if !valid_node_name(&s.node) || !valid_nonce(&s.nonce) {
            return Err(AuthError::Malformed);
        }
        check_window(s.timestamp_ms, now_ms)?;
        let sig = decode_signature(&s.signature)?;
        self.mac_request(s.timestamp_ms, &s.nonce, &s.node, method, path, body)
            .verify_slice(&sig)
            .map_err(|_| AuthError::Signature)
    }

    /// Checks a response to the request that carried `nonce`, from
    /// `expected_node`.
    #[allow(clippy::too_many_arguments)] // every part of the signed message
    pub fn verify_response(
        &self,
        s: &Signed,
        expected_node: &str,
        nonce: &str,
        status: u16,
        path: &str,
        body: &[u8],
        now_ms: i64,
    ) -> Result<(), AuthError> {
        if s.node != expected_node {
            return Err(AuthError::UnknownSender);
        }
        check_window(s.timestamp_ms, now_ms)?;
        let sig = decode_signature(&s.signature)?;
        self.mac_response(s.timestamp_ms, nonce, &s.node, status, path, body)
            .verify_slice(&sig)
            .map_err(|_| AuthError::Signature)
    }
}

fn check_window(ts: i64, now: i64) -> Result<(), AuthError> {
    let skew = i64::try_from(MAX_SKEW.as_millis()).unwrap_or(i64::MAX);
    if now.abs_diff(ts) > skew.unsigned_abs() {
        return Err(AuthError::Timestamp);
    }
    Ok(())
}

fn decode_signature(s: &str) -> Result<Vec<u8>, AuthError> {
    let hex_part = s.strip_prefix("v1=").ok_or(AuthError::Malformed)?;
    let sig = hex::decode(hex_part).map_err(|_| AuthError::Malformed)?;
    if sig.len() != 32 {
        return Err(AuthError::Malformed);
    }
    Ok(sig)
}

/// Reads the four authentication headers.
pub fn read_signed(headers: &http::HeaderMap) -> Result<Signed, AuthError> {
    let get = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .ok_or(AuthError::Malformed)
    };
    Ok(Signed {
        node: get(HEADER_NODE)?,
        timestamp_ms: get(HEADER_TIMESTAMP)?
            .parse()
            .map_err(|_| AuthError::Malformed)?,
        nonce: get(HEADER_NONCE)?,
        signature: get(HEADER_SIGNATURE)?,
    })
}

/// Writes the four authentication headers.
pub fn write_signed(headers: &mut http::HeaderMap, s: &Signed) {
    let mut put = |name: &'static str, value: String| {
        if let Ok(v) = http::HeaderValue::from_str(&value) {
            headers.insert(name, v);
        }
    };
    put(HEADER_NODE, s.node.clone());
    put(HEADER_TIMESTAMP, s.timestamp_ms.to_string());
    put(HEADER_NONCE, s.nonce.clone());
    put(HEADER_SIGNATURE, s.signature.clone());
}

// ------------------------------------------------------------- bodies

/// `POST /cluster/v1/changes`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangesRequest {
    pub v: u32,
    pub changes: Vec<WireChange>,
}

/// Outcome counts of a [`ChangesRequest`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangesResponse {
    pub applied: u32,
    pub duplicate: u32,
    pub stale: u32,
    pub ignored: u32,
    /// Changes that could not be read (skipped).
    pub invalid: u32,
}

/// `POST /cluster/v1/blocks`: the caller's digest of its own list.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlocksRequest {
    pub v: u32,
    pub digest: String,
}

/// The responder's active blocks and tombstones; empty lists with
/// `same: true` when its digest equals the caller's.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlocksResponse {
    pub v: u32,
    pub node: String,
    pub digest: String,
    pub same: bool,
    #[serde(default)]
    pub blocks: Vec<WireBlock>,
    #[serde(default)]
    pub tombstones: Vec<WireTombstone>,
}

/// One change ([`shield_block::Change`]); times in unix milliseconds,
/// keys as `active_blocks.target` strings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WireChange {
    Strike {
        id: Uuid,
        at_ms: i64,
        key: String,
        rules: Vec<WireRule>,
    },
    AuthFailure {
        id: Uuid,
        at_ms: i64,
        ip: IpAddr,
    },
    Block {
        id: Uuid,
        at_ms: i64,
        block: WireBlock,
        actor: String,
        #[serde(default)]
        note: Option<String>,
        #[serde(default)]
        auth_reset: bool,
    },
    Release {
        id: Uuid,
        at_ms: i64,
        target: String,
        actor: String,
        #[serde(default)]
        note: Option<String>,
        #[serde(default)]
        forgive: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireRule {
    pub rule: String,
    pub stage: Stage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireBlock {
    pub key: String,
    pub level: u8,
    /// `None` = indefinite.
    #[serde(default)]
    pub until_ms: Option<i64>,
    #[serde(default)]
    pub strike_count: u32,
    pub since_ms: i64,
    #[serde(default)]
    pub kernel: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireTombstone {
    pub key: String,
    pub at_ms: i64,
}

fn ms(t: UtcDateTime) -> i64 {
    datetime::unix_millis(t)
}

fn from_ms(v: i64) -> Result<UtcDateTime, String> {
    datetime::from_unix_millis(v).ok_or_else(|| format!("time out of range: {v}"))
}

/// `Err` when the version time `v` is more than [`MAX_VERSION_AHEAD`]
/// ahead of `now_ms`.
fn not_ahead(v: i64, now_ms: i64, what: &str) -> Result<(), String> {
    let limit = i64::try_from(MAX_VERSION_AHEAD.as_millis()).unwrap_or(i64::MAX);
    if v > now_ms.saturating_add(limit) {
        return Err(format!(
            "{what} is stamped {} s ahead of this instance's clock (more than {} s)",
            v.saturating_sub(now_ms) / 1000,
            MAX_VERSION_AHEAD.as_secs()
        ));
    }
    Ok(())
}

fn field(s: &str, what: &str) -> Result<String, String> {
    if s.len() > MAX_FIELD {
        return Err(format!("{what} longer than {MAX_FIELD} bytes"));
    }
    Ok(s.to_string())
}

fn opt_field(s: &Option<String>, what: &str) -> Result<Option<String>, String> {
    s.as_deref().map(|s| field(s, what)).transpose()
}

impl From<&BlockRecord> for WireBlock {
    fn from(b: &BlockRecord) -> Self {
        Self {
            key: b.key.to_string(),
            level: b.level,
            until_ms: b.until.map(ms),
            strike_count: b.strike_count,
            since_ms: ms(b.since),
            kernel: b.kernel,
        }
    }
}

impl WireBlock {
    /// [`WireBlock::to_record`], refused when its version (`since`) is
    /// more than [`MAX_VERSION_AHEAD`] ahead of `now_ms`.
    pub fn to_record_at(&self, now_ms: i64) -> Result<BlockRecord, String> {
        not_ahead(self.since_ms, now_ms, "the block")?;
        self.to_record()
    }

    pub fn to_record(&self) -> Result<BlockRecord, String> {
        if self.level == 0 {
            return Err("block level 0".into());
        }
        Ok(BlockRecord {
            key: self.key.parse()?,
            level: self.level,
            until: self.until_ms.map(from_ms).transpose()?,
            strike_count: self.strike_count,
            since: from_ms(self.since_ms)?,
            kernel: self.kernel,
        })
    }
}

impl From<&Tombstone> for WireTombstone {
    fn from(t: &Tombstone) -> Self {
        Self {
            key: t.key.to_string(),
            at_ms: ms(t.at),
        }
    }
}

impl WireTombstone {
    /// [`WireTombstone::to_tombstone`], refused when it is more than
    /// [`MAX_VERSION_AHEAD`] ahead of `now_ms`.
    pub fn to_tombstone_at(&self, now_ms: i64) -> Result<Tombstone, String> {
        not_ahead(self.at_ms, now_ms, "the release")?;
        self.to_tombstone()
    }

    pub fn to_tombstone(&self) -> Result<Tombstone, String> {
        Ok(Tombstone {
            key: self.key.parse()?,
            at: from_ms(self.at_ms)?,
        })
    }
}

impl From<&Change> for WireChange {
    fn from(c: &Change) -> Self {
        let (id, at_ms) = (c.id, ms(c.at));
        match &c.kind {
            ChangeKind::Strike { key, rules } => WireChange::Strike {
                id,
                at_ms,
                key: key.to_string(),
                rules: rules
                    .iter()
                    .map(|r| WireRule {
                        rule: r.rule.clone(),
                        stage: r.stage,
                    })
                    .collect(),
            },
            ChangeKind::AuthFailure { ip } => WireChange::AuthFailure { id, at_ms, ip: *ip },
            ChangeKind::Block {
                block,
                actor,
                note,
                auth_reset,
            } => WireChange::Block {
                id,
                at_ms,
                block: block.into(),
                actor: actor.clone(),
                note: note.clone(),
                auth_reset: *auth_reset,
            },
            ChangeKind::Release {
                target,
                actor,
                note,
                forgive,
            } => WireChange::Release {
                id,
                at_ms,
                target: target.to_string(),
                actor: actor.clone(),
                note: note.clone(),
                forgive: *forgive,
            },
        }
    }
}

impl WireChange {
    /// The change as received at `now_ms` (the receiver's clock), or why
    /// it cannot be used: [`WireChange::to_change`], and a block version or
    /// release more than [`MAX_VERSION_AHEAD`] ahead of `now_ms` is refused
    /// (strikes and failed authentications are counted at the receiver's
    /// time at the latest anyway).
    pub fn to_change_at(&self, now_ms: i64) -> Result<Change, String> {
        match self {
            WireChange::Block { block, .. } => not_ahead(block.since_ms, now_ms, "the block")?,
            WireChange::Release { at_ms, .. } => not_ahead(*at_ms, now_ms, "the release")?,
            WireChange::Strike { .. } | WireChange::AuthFailure { .. } => {}
        }
        self.to_change()
    }

    /// The change, or why it cannot be read.
    pub fn to_change(&self) -> Result<Change, String> {
        let (id, at_ms, kind) = match self {
            WireChange::Strike {
                id,
                at_ms,
                key,
                rules,
            } => {
                if rules.is_empty() || rules.len() > MAX_RULES {
                    return Err(format!("a strike carries 1..={MAX_RULES} rules"));
                }
                let rules = rules
                    .iter()
                    .map(|r| {
                        Ok(StrikeRule {
                            rule: field(&r.rule, "rule")?,
                            stage: r.stage,
                        })
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                let key: BlockKey = key.parse()?;
                (*id, *at_ms, ChangeKind::Strike { key, rules })
            }
            WireChange::AuthFailure { id, at_ms, ip } => {
                (*id, *at_ms, ChangeKind::AuthFailure { ip: *ip })
            }
            WireChange::Block {
                id,
                at_ms,
                block,
                actor,
                note,
                auth_reset,
            } => (
                *id,
                *at_ms,
                ChangeKind::Block {
                    block: block.to_record()?,
                    actor: field(actor, "actor")?,
                    note: opt_field(note, "note")?,
                    auth_reset: *auth_reset,
                },
            ),
            WireChange::Release {
                id,
                at_ms,
                target,
                actor,
                note,
                forgive,
            } => (
                *id,
                *at_ms,
                ChangeKind::Release {
                    target: target.parse::<Principal>()?,
                    actor: field(actor, "actor")?,
                    note: opt_field(note, "note")?,
                    forgive: *forgive,
                },
            ),
        };
        Ok(Change {
            id,
            at: from_ms(at_ms)?,
            kind,
        })
    }
}

/// Wire form of a snapshot.
pub fn wire_snapshot(s: &ReplicationSnapshot) -> (Vec<WireBlock>, Vec<WireTombstone>) {
    (
        s.blocks.iter().map(WireBlock::from).collect(),
        s.tombstones.iter().map(WireTombstone::from).collect(),
    )
}

/// Reads a peer's lists received at `now_ms` (the receiver's clock);
/// entries that cannot be read, and block versions and tombstones more than
/// [`MAX_VERSION_AHEAD`] ahead of `now_ms`, are skipped and counted.
pub fn read_snapshot_at(
    blocks: &[WireBlock],
    tombstones: &[WireTombstone],
    now_ms: i64,
) -> (ReplicationSnapshot, usize) {
    let mut bad = 0usize;
    let blocks = blocks
        .iter()
        .filter_map(|b| b.to_record_at(now_ms).map_err(|_| bad += 1).ok())
        .collect();
    let tombstones = tombstones
        .iter()
        .filter_map(|t| t.to_tombstone_at(now_ms).map_err(|_| bad += 1).ok())
        .collect();
    (ReplicationSnapshot { blocks, tombstones }, bad)
}

/// Reads a peer's lists; entries that cannot be read are skipped and
/// counted. (No clock check: see [`read_snapshot_at`].)
pub fn read_snapshot(
    blocks: &[WireBlock],
    tombstones: &[WireTombstone],
) -> (ReplicationSnapshot, usize) {
    let mut bad = 0usize;
    let blocks = blocks
        .iter()
        .filter_map(|b| b.to_record().map_err(|_| bad += 1).ok())
        .collect();
    let tombstones = tombstones
        .iter()
        .filter_map(|t| t.to_tombstone().map_err(|_| bad += 1).ok())
        .collect();
    (ReplicationSnapshot { blocks, tombstones }, bad)
}

/// Digest of a block list: equal on two instances when they hold the same
/// block versions and tombstones (per-instance counters such as
/// `strike_count` and suppressed hits are left out).
pub fn digest(s: &ReplicationSnapshot) -> String {
    let mut blocks: Vec<(String, u8, Option<i64>, i64, bool)> = s
        .blocks
        .iter()
        .map(|b| {
            (
                b.key.to_string(),
                b.level,
                b.until.map(ms),
                ms(b.since),
                b.kernel,
            )
        })
        .collect();
    blocks.sort();
    let mut tombs: Vec<(String, i64)> = s
        .tombstones
        .iter()
        .map(|t| (t.key.to_string(), ms(t.at)))
        .collect();
    tombs.sort();
    let bytes = serde_json::to_vec(&(blocks, tombs)).unwrap_or_default();
    hex::encode(Sha256::digest(&bytes))
}

// ------------------------------------------------------------- halts

/// `POST /cluster/v1/halts`: the digest of the caller's halts and
/// tombstones, and the most recent of them (all of them when they fit in
/// one request, see [`halts_request`]). The receiver merges them and
/// answers with its own lists, unless its digest is the caller's.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HaltsRequest {
    pub v: u32,
    pub digest: String,
    #[serde(default)]
    pub halts: Vec<WireHalt>,
    #[serde(default)]
    pub tombstones: Vec<WireHaltTombstone>,
}

/// The responder's halts and tombstones after it merged the request;
/// empty lists with `same: true` when its digest equals the caller's.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HaltsResponse {
    pub v: u32,
    pub node: String,
    pub digest: String,
    pub same: bool,
    #[serde(default)]
    pub halts: Vec<WireHalt>,
    #[serde(default)]
    pub tombstones: Vec<WireHaltTombstone>,
}

/// One halt ([`HaltRecord`]); times in unix milliseconds. Strings, so
/// one entry a version does not know (a new target kind or scope) is
/// skipped rather than refusing the whole list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireHalt {
    /// `global`, `key:<id>`, `user:<id>` or `ip:<address>`.
    pub target: String,
    /// `all` or `agents`.
    pub scope: String,
    pub since_ms: i64,
    /// `None` = until released.
    #[serde(default)]
    pub until_ms: Option<i64>,
    /// `manual` or `auto` (a fail-safe halt is never sent).
    pub origin: String,
    pub actor: String,
    #[serde(default)]
    pub note: Option<String>,
    /// The instance it was engaged on.
    #[serde(default)]
    pub node: Option<String>,
}

/// A released halt: older versions of the target are not adopted again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireHaltTombstone {
    pub target: String,
    pub at_ms: i64,
}

impl From<&HaltRecord> for WireHalt {
    fn from(r: &HaltRecord) -> Self {
        Self {
            target: r.target.to_string(),
            scope: r.scope.as_str().to_string(),
            since_ms: r.since_ms,
            until_ms: r.until_ms,
            origin: r.origin.as_str().to_string(),
            actor: r.actor.clone(),
            note: r.note.clone(),
            node: r.node.clone(),
        }
    }
}

impl WireHalt {
    /// The halt, refused when it cannot be read, when its version
    /// (`since`) is more than [`MAX_VERSION_AHEAD`] ahead of `now_ms`, or
    /// when it claims to be a fail-safe halt (those stay on the instance
    /// whose record was damaged).
    pub fn to_record_at(&self, now_ms: i64) -> Result<HaltRecord, String> {
        not_ahead(self.since_ms, now_ms, "the halt")?;
        from_ms(self.since_ms)?;
        if let Some(u) = self.until_ms {
            from_ms(u)?;
        }
        let origin = match self.origin.as_str() {
            "manual" => HaltOrigin::Manual,
            "auto" => HaltOrigin::Auto,
            other => return Err(format!("halt origin {other:?} is not replicated")),
        };
        if self.actor.is_empty() {
            return Err("halt without an actor".into());
        }
        if let Some(n) = &self.node {
            if !valid_node_name(n) {
                return Err("invalid node name in a halt".into());
            }
        }
        Ok(HaltRecord {
            target: field(&self.target, "halt target")?.parse::<HaltTarget>()?,
            scope: self.scope.parse::<HaltScope>()?,
            since_ms: self.since_ms,
            until_ms: self.until_ms,
            origin,
            actor: field(&self.actor, "halt actor")?,
            note: opt_field(&self.note, "halt note")?,
            node: self.node.clone(),
        })
    }
}

impl From<&HaltTombstone> for WireHaltTombstone {
    fn from(t: &HaltTombstone) -> Self {
        Self {
            target: t.target.to_string(),
            at_ms: t.at_ms,
        }
    }
}

impl WireHaltTombstone {
    /// The tombstone, refused when it cannot be read or is more than
    /// [`MAX_VERSION_AHEAD`] ahead of `now_ms`.
    pub fn to_tombstone_at(&self, now_ms: i64) -> Result<HaltTombstone, String> {
        not_ahead(self.at_ms, now_ms, "the halt release")?;
        from_ms(self.at_ms)?;
        Ok(HaltTombstone {
            target: field(&self.target, "halt target")?.parse::<HaltTarget>()?,
            at_ms: self.at_ms,
        })
    }
}

/// Wire form of a halt list.
pub fn wire_halts(s: &HaltSnapshot) -> (Vec<WireHalt>, Vec<WireHaltTombstone>) {
    (
        s.halts.iter().map(WireHalt::from).collect(),
        s.tombstones.iter().map(WireHaltTombstone::from).collect(),
    )
}

/// Reads a peer's halt lists received at `now_ms`; entries that cannot be
/// read or are refused (see [`WireHalt::to_record_at`]) are skipped and
/// counted.
pub fn read_halts_at(
    halts: &[WireHalt],
    tombstones: &[WireHaltTombstone],
    now_ms: i64,
) -> (HaltSnapshot, usize) {
    let mut bad = 0usize;
    let halts = halts
        .iter()
        .filter_map(|h| h.to_record_at(now_ms).map_err(|_| bad += 1).ok())
        .collect();
    let tombstones = tombstones
        .iter()
        .filter_map(|t| t.to_tombstone_at(now_ms).map_err(|_| bad += 1).ok())
        .collect();
    (HaltSnapshot { halts, tombstones }, bad)
}

/// Digest of a halt list: equal on two instances that hold the same
/// halts (every field) and tombstones.
pub fn halt_digest(s: &HaltSnapshot) -> String {
    let (halts, tombs) = wire_halts(s);
    let mut halts: Vec<String> = halts
        .iter()
        .map(|h| serde_json::to_string(h).unwrap_or_default())
        .collect();
    halts.sort();
    let mut tombs: Vec<(String, i64)> = tombs.into_iter().map(|t| (t.target, t.at_ms)).collect();
    tombs.sort();
    let bytes = serde_json::to_vec(&(halts, tombs)).unwrap_or_default();
    hex::encode(Sha256::digest(&bytes))
}

/// The body of a [`HaltsRequest`] for the list `s`: every halt and
/// tombstone when they fit in [`MAX_REQUEST_BODY`], else the most recent
/// ones that do (a change made here is always the most recent of its
/// target, so it is pushed at once; the rest reaches the peer through the
/// answer to its own requests, which carry no such limit).
pub fn halts_request(s: &HaltSnapshot) -> Vec<u8> {
    let digest = halt_digest(s);
    let (mut halts, mut tombstones) = wire_halts(s);
    let encode = |h: &[WireHalt], t: &[WireHaltTombstone]| {
        serde_json::to_vec(&HaltsRequest {
            v: VERSION,
            digest: digest.clone(),
            halts: h.to_vec(),
            tombstones: t.to_vec(),
        })
        .unwrap_or_default()
    };
    let body = encode(&halts, &tombstones);
    if body.len() <= MAX_REQUEST_BODY {
        return body;
    }
    halts.sort_by_key(|h| std::cmp::Reverse(h.since_ms));
    tombstones.sort_by_key(|t| std::cmp::Reverse(t.at_ms));
    let (mut nh, mut nt) = (halts.len(), tombstones.len());
    loop {
        nh /= 2;
        nt /= 2;
        let body = encode(&halts[..nh], &tombstones[..nt]);
        if body.len() <= MAX_REQUEST_BODY || (nh == 0 && nt == 0) {
            return body;
        }
    }
}

// ------------------------------------------------------------- usage

/// Most usage entries (rate, token and risk entries together) per request.
pub const MAX_USAGE_ENTRIES: usize = 4096;
/// Most parts of a rate-limit bucket key.
pub const MAX_KEY_PARTS: usize = 4;
/// Longest rate-limiter name.
const MAX_LIMITER: usize = 32;
/// Most content fingerprints per risk entry.
pub const MAX_FINGERPRINTS: usize = 64;
/// A rate entry's virtual arrival time may lie at most this far from the
/// moment it is sent (a bucket key whose requests ended earlier has no
/// outstanding usage; later is impossible for a bucket of a sane rate).
pub const MAX_RATE_OFFSET: Duration = Duration::from_secs(3600);
/// Largest risk contribution of one entry (a single verdict adds at most
/// 2; entries of one principal are summed while a peer is unreachable).
pub const MAX_RISK_ADD: f64 = 1000.0;
/// Most tokens of one quota entry (2^40, far above any day's charges of
/// one bucket; the sender sums an entry only up to it). The receiver also
/// caps what an entry counts by its own budgets.
pub const MAX_TOKENS: u64 = 1 << 40;

/// `POST /cluster/v1/usage`: usage of the sender since its last
/// acknowledged request. `boot` names the sender's process (random at
/// start) and `seq` grows by one per new request of that process to this
/// peer: a request is retried with the same `seq` until acknowledged, and
/// the receiver applies a `(boot, seq)` only once (see the crate docs,
/// "Shared usage").
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageRequest {
    pub v: u32,
    pub boot: Uuid,
    pub seq: u64,
    #[serde(default)]
    pub rates: Vec<WireRate>,
    #[serde(default)]
    pub tokens: Vec<WireTokens>,
    #[serde(default)]
    pub risk: Vec<WireRisk>,
}

impl UsageRequest {
    /// Number of entries.
    pub fn len(&self) -> usize {
        self.rates.len() + self.tokens.len() + self.risk.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Requests served from one rate-limit bucket: `n` requests whose
/// virtual arrival time (the theoretical arrival time a bucket that saw
/// only them would have, GCRA) lies `v_us` microseconds after the moment
/// the request was encoded (negative: in the past). `cell_us` is the
/// sender's emission interval of that bucket (informational; the receiver
/// uses its own).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireRate {
    pub limiter: String,
    pub key: Vec<String>,
    pub n: u32,
    pub v_us: i64,
    pub cell_us: u64,
}

/// Tokens charged to a quota bucket on a UTC day (`YYYY-MM-DD`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireTokens {
    pub bucket: String,
    pub day: String,
    pub tokens: u64,
}

/// A risk contribution: `add` as counted on the sender `age_ms` before
/// the request was encoded (the receiver decays it for that age),
/// `window_ms` the sender's decay time constant, `fp` the fingerprints of
/// the content counted (so the same content sent to two instances counts
/// once).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WireRisk {
    pub principal: String,
    pub add: f64,
    pub age_ms: u64,
    pub window_ms: u64,
    #[serde(default)]
    pub fp: Vec<u64>,
}

/// Outcome of a [`UsageRequest`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageResponse {
    pub v: u32,
    /// Entries applied.
    pub applied: u32,
    /// Entries this instance did not take (kind not shared here, table
    /// full, too old).
    pub dropped: u32,
    /// Entries that could not be read (skipped).
    pub invalid: u32,
    /// The request was applied before (a retry): nothing was applied now.
    #[serde(default)]
    pub duplicate: bool,
}

impl WireRate {
    /// Why the entry cannot be used, if it cannot.
    pub fn check(&self) -> Result<(), String> {
        if self.limiter.is_empty() || self.limiter.len() > MAX_LIMITER {
            return Err("limiter name".into());
        }
        if self.key.is_empty() || self.key.len() > MAX_KEY_PARTS {
            return Err(format!("a bucket key has 1..={MAX_KEY_PARTS} parts"));
        }
        for k in &self.key {
            field(k, "bucket key")?;
        }
        if self.n == 0 || self.cell_us == 0 {
            return Err("empty rate entry".into());
        }
        let limit = i64::try_from(MAX_RATE_OFFSET.as_micros()).unwrap_or(i64::MAX);
        if self.v_us.unsigned_abs() > limit.unsigned_abs() {
            return Err("virtual arrival time out of range".into());
        }
        Ok(())
    }
}

/// `true` for `YYYY-MM-DD` (digits and dashes in place; the receiver
/// parses the date itself).
pub fn valid_day(day: &str) -> bool {
    let b = day.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            _ => c.is_ascii_digit(),
        })
}

impl WireTokens {
    pub fn check(&self) -> Result<(), String> {
        field(&self.bucket, "quota bucket")?;
        if self.bucket.is_empty()
            || self.tokens == 0
            || self.tokens > MAX_TOKENS
            || !valid_day(&self.day)
        {
            return Err("token entry".into());
        }
        Ok(())
    }
}

impl WireRisk {
    pub fn check(&self) -> Result<(), String> {
        field(&self.principal, "risk principal")?;
        if self.principal.is_empty()
            || !self.add.is_finite()
            || self.add <= 0.0
            || self.add > MAX_RISK_ADD
            || self.window_ms == 0
            || self.fp.len() > MAX_FINGERPRINTS
        {
            return Err("risk entry".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer() -> Signer {
        Signer::new(Secret::new(vec![7u8; 32]).unwrap())
    }

    #[test]
    fn short_secrets_are_refused_and_never_printed() {
        assert!(Secret::new(vec![1u8; 31]).is_err());
        let s = Secret::new(b"0123456789abcdef0123456789abcdef".to_vec()).unwrap();
        assert_eq!(format!("{s:?}"), "Secret(..)");
        assert!(!format!("{:?}", Signer::new(s)).contains("0123"));
    }

    #[test]
    fn requests_verify_and_tampering_fails() {
        let s = signer();
        let body = br#"{"v":1}"#;
        let now = unix_ms_now();
        let m = s.sign_request("a", "POST", CHANGES_PATH, body);
        assert_eq!(
            s.verify_request(&m, "POST", CHANGES_PATH, body, now),
            Ok(())
        );
        let bad = [
            (m.clone(), "POST", BLOCKS_PATH, &body[..]),
            (m.clone(), "GET", CHANGES_PATH, &body[..]),
            (m.clone(), "POST", CHANGES_PATH, &br#"{"v":2}"#[..]),
            (
                Signed {
                    node: "b".into(),
                    ..m.clone()
                },
                "POST",
                CHANGES_PATH,
                &body[..],
            ),
            (
                Signed {
                    nonce: new_nonce(),
                    ..m.clone()
                },
                "POST",
                CHANGES_PATH,
                &body[..],
            ),
        ];
        for (msg, method, path, b) in bad {
            assert_eq!(
                s.verify_request(&msg, method, path, b, now),
                Err(AuthError::Signature)
            );
        }
        let other = Signer::new(Secret::new(vec![8u8; 32]).unwrap());
        assert_eq!(
            other.verify_request(&m, "POST", CHANGES_PATH, body, now),
            Err(AuthError::Signature)
        );
        let skew = MAX_SKEW.as_millis() as i64;
        assert_eq!(
            s.verify_request(&m, "POST", CHANGES_PATH, body, now + skew + 5_000),
            Err(AuthError::Timestamp)
        );
        for bad in [
            Signed {
                node: "a\nb".into(),
                ..m.clone()
            },
            Signed {
                nonce: "xyz".into(),
                ..m.clone()
            },
            Signed {
                signature: "v2=00".into(),
                ..m.clone()
            },
        ] {
            assert_eq!(
                s.verify_request(&bad, "POST", CHANGES_PATH, body, now),
                Err(AuthError::Malformed)
            );
        }
    }

    #[test]
    fn responses_are_bound_to_the_request() {
        let s = signer();
        let nonce = new_nonce();
        let r = s.sign_response("b", &nonce, 200, BLOCKS_PATH, b"{}");
        let now = unix_ms_now();
        assert!(s
            .verify_response(&r, "b", &nonce, 200, BLOCKS_PATH, b"{}", now)
            .is_ok());
        assert!(s
            .verify_response(&r, "b", &new_nonce(), 200, BLOCKS_PATH, b"{}", now)
            .is_err());
        assert!(s
            .verify_response(&r, "c", &nonce, 200, BLOCKS_PATH, b"{}", now)
            .is_err());
        assert!(s
            .verify_response(&r, "b", &nonce, 500, BLOCKS_PATH, b"{}", now)
            .is_err());
    }

    #[test]
    fn changes_round_trip_through_json() {
        let t = datetime::from_unix_millis(1_765_000_000_123).unwrap();
        let block = BlockRecord {
            key: "key-ip:192.0.2.1/team".parse().unwrap(),
            level: 2,
            until: Some(t + datetime::SignedDuration::minutes(60)),
            strike_count: 4,
            since: t,
            kernel: false,
        };
        let changes = [
            Change {
                id: Uuid::now_v7(),
                at: t,
                kind: ChangeKind::Strike {
                    key: "unauth-ip:192.0.2.1".parse().unwrap(),
                    rules: vec![StrikeRule {
                        rule: "r".into(),
                        stage: Stage::Transport,
                    }],
                },
            },
            Change {
                id: Uuid::now_v7(),
                at: t,
                kind: ChangeKind::AuthFailure {
                    ip: "2001:db8::".parse().unwrap(),
                },
            },
            Change {
                id: Uuid::now_v7(),
                at: t,
                kind: ChangeKind::Block {
                    block: block.clone(),
                    actor: "auto".into(),
                    note: Some("r".into()),
                    auth_reset: false,
                },
            },
            Change {
                id: Uuid::now_v7(),
                at: t,
                kind: ChangeKind::Release {
                    target: Principal::User("u".into()),
                    actor: "alice".into(),
                    note: None,
                    forgive: true,
                },
            },
        ];
        for c in &changes {
            let json = serde_json::to_string(&WireChange::from(c)).unwrap();
            let back: WireChange = serde_json::from_str(&json).unwrap();
            assert_eq!(&back.to_change().unwrap(), c, "{json}");
        }
        // Unreadable keys are refused.
        let mut w = WireChange::from(&changes[0]);
        if let WireChange::Strike { key, .. } = &mut w {
            *key = "nonsense".into();
        }
        assert!(w.to_change().is_err());
        // The digest ignores strike counts but not versions.
        let snap = |b: BlockRecord| ReplicationSnapshot {
            blocks: vec![b],
            tombstones: vec![],
        };
        let d = digest(&snap(block.clone()));
        assert_eq!(
            d,
            digest(&snap(BlockRecord {
                strike_count: 9,
                ..block.clone()
            }))
        );
        assert_ne!(
            d,
            digest(&snap(BlockRecord {
                since: t + datetime::SignedDuration::milliseconds(1),
                ..block
            }))
        );
    }

    /// Block versions, releases and tombstones stamped more than
    /// `MAX_VERSION_AHEAD` ahead of the receiver's clock are refused, in
    /// pushed changes and in a compared list; strikes are not (the block
    /// list counts them at its own time at the latest), and times within
    /// the limit (or in the past) are taken.
    #[test]
    fn versions_far_ahead_of_the_receivers_clock_are_refused() {
        let now = 1_765_000_000_000i64;
        let ahead = i64::try_from(MAX_VERSION_AHEAD.as_millis()).unwrap();
        let block = |since_ms: i64| WireBlock {
            key: "user:u".into(),
            level: 1,
            until_ms: Some(since_ms.saturating_add(3_600_000)),
            strike_count: 0,
            since_ms,
            kernel: false,
        };
        let change = |b: WireBlock| WireChange::Block {
            id: Uuid::now_v7(),
            at_ms: b.since_ms,
            block: b,
            actor: "auto".into(),
            note: None,
            auth_reset: false,
        };
        let release = |at_ms: i64| WireChange::Release {
            id: Uuid::now_v7(),
            at_ms,
            target: "user:u".into(),
            actor: "alice".into(),
            note: None,
            forgive: false,
        };
        for ok in [now - 86_400_000, now, now + 30_000, now + ahead] {
            assert!(change(block(ok)).to_change_at(now).is_ok(), "{ok}");
            assert!(release(ok).to_change_at(now).is_ok(), "{ok}");
        }
        for bad in [now + ahead + 1, now + 365 * 86_400_000, i64::MAX] {
            assert!(change(block(bad)).to_change_at(now).is_err(), "{bad}");
            assert!(release(bad).to_change_at(now).is_err(), "{bad}");
            // Without the clock check (decoding only) they read.
            if bad != i64::MAX {
                assert!(change(block(bad)).to_change().is_ok());
            }
        }
        let strike = WireChange::Strike {
            id: Uuid::now_v7(),
            at_ms: now + 365 * 86_400_000,
            key: "user:u".into(),
            rules: vec![WireRule {
                rule: "r".into(),
                stage: Stage::Transport,
            }],
        };
        assert!(strike.to_change_at(now).is_ok());
        let tomb = |at_ms: i64| WireTombstone {
            key: "user:v".into(),
            at_ms,
        };
        let (snap, bad) = read_snapshot_at(
            &[block(now), block(now + ahead + 1)],
            &[tomb(now - 1_000), tomb(now + 365 * 86_400_000)],
            now,
        );
        assert_eq!(bad, 2);
        assert_eq!(snap.blocks.len(), 1);
        assert_eq!(snap.tombstones.len(), 1);
        assert_eq!(datetime::unix_millis(snap.blocks[0].since), now);
        assert_eq!(datetime::unix_millis(snap.tombstones[0].at), now - 1_000);
    }
}
