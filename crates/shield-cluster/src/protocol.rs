//! The wire protocol between peers (version 1): JSON bodies, HMAC-SHA256
//! signed requests and responses. Public so tools and tests can speak it;
//! the crate docs describe the protocol.

use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shield_block::{
    BlockKey, BlockRecord, Change, ChangeKind, ReplicationSnapshot, StrikeRule, Tombstone,
};
use shield_core::datetime::{self, UtcDateTime};
use shield_core::{Principal, Stage};
use uuid::Uuid;

/// Protocol version carried in every body (`v`).
pub const VERSION: u32 = 1;
/// Changes pushed by a peer (`POST`, [`ChangesRequest`] → [`ChangesResponse`]).
pub const CHANGES_PATH: &str = "/cluster/v1/changes";
/// Periodic comparison (`POST`, [`BlocksRequest`] → [`BlocksResponse`]).
pub const BLOCKS_PATH: &str = "/cluster/v1/blocks";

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

/// Reads a peer's lists; entries that cannot be read are skipped and
/// counted.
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
}
