//! Changes to the configuration file through the admin API (role
//! `admin`): token management (`/admin/tokens...`) and configuration
//! editing (`/admin/config`: the settings of `shield set` and `shield
//! unset`, nothing else; the file itself is never sent or taken as text).
//!
//! # Where the change goes
//!
//! Tokens live in the configuration file (`admin.tokens`, `auth.keys`),
//! and so do their changes: there is no second store. The binary gives the
//! admin API a [`ConfigFile`] that reads the file, applies a [`Change`]
//! with the same code as `shield set` (the leading comment block is kept,
//! the result must load like the file at startup), and replaces the file
//! atomically (temporary file and rename, mode 0600). The running
//! configuration then takes the change through the ordinary reload. When
//! the reload refuses the new file, the previous text is written back, but
//! only while the file still holds the text just written: a file someone
//! changed meanwhile is left as it is and the answer says so
//! (`written_back: false`), so a change made by hand is never overwritten.
//!
//! # One change at a time, on the text the caller saw
//!
//! Every answer that can lead to a change carries `base`, the SHA-256 of
//! the file text it was made from, and every change must send it back. A
//! change made on another text (someone ran `shield set`, edited the file
//! or used the console from another tab meanwhile) is refused with 409
//! `config_changed`, so nobody overwrites a change they have not seen.
//! Changes of the admin API run one after the other.
//!
//! # What is never shown
//!
//! Token secrets are never stored: the file keeps the SHA-256 of a new
//! secret, and the secret is in the answer of the request that created it
//! only. Lists carry ids, roles, expiry, networks and whether a second
//! factor is set, never `sha256`, `key` or `totp_secret_file`. The preview
//! (`dry_run`) of a change is a line diff of the parsed file before and
//! after it, both written in one canonical form, with every value of a
//! secret-looking key replaced by `<redacted>`, every URL shortened to its
//! scheme and host, and no comments ([`redacted_diff`]).
//!
//! # Guards
//!
//! - Changes are off unless `admin.manage.enabled` is set: every change
//!   (`POST`) is refused with 403 `management_disabled` and the console
//!   shows the views read-only. The lists and settings can still be read.
//!   Without the switch, a stolen admin token cannot add tokens or change
//!   where requests go.
//! - With it, only a request that passed a second factor may change
//!   anything: a token with `totp_secret_file`, or a single sign-on token
//!   whose `amr` satisfied `admin.jwt.require_amr`. A request without one
//!   is refused with 403 `second_factor_required`, also when no identity
//!   has a second factor configured (no factor, no changes).
//! - The token making the request cannot change or revoke itself
//!   (409 `own_token`): an administrator cannot lock themselves out
//!   through the console, and the remaining admin access is never the one
//!   being edited. Because only the `admin` role may change tokens, at
//!   least one admin token (the caller's, or the environment's or single
//!   sign-on administrator) always remains.
//! - `upstream` cannot be moved to another scheme, host or port while
//!   the file sets an upstream credential (`upstream.api_key`,
//!   `upstream.api_key_file` or an `upstream.headers.<name>.secret`; 409
//!   `upstream_credentials`): it would be sent to the new address. That
//!   change is made in the file.
//! - New tokens get no second factor here: enrolment (`shield totp new`)
//!   writes a secret file and stays on the machine.

use std::net::IpAddr;

use ipnet::IpNet;
use ring::rand::SecureRandom as _;
use serde::Deserialize;
use serde_yaml::{Mapping, Value};
use sha2::{Digest, Sha256};
use shield_config::AdminRole;
use shield_core::datetime;

/// Reads, changes and writes the configuration file for the admin API
/// (implemented by the binary with the code of `shield set`). Every method
/// may block (file system): the admin API calls them off the async
/// runtime.
pub trait ConfigFile: Send + Sync + 'static {
    /// The file's current text.
    fn read(&self) -> Result<String, String>;
    /// `change` applied to `text`, validated like a configuration load:
    /// the new text, or why it was refused. Writes nothing.
    fn apply(&self, text: &str, change: &Change) -> Result<Applied, ChangeError>;
    /// Replaces the file with `text` atomically.
    fn write(&self, text: &str) -> Result<(), String>;
    /// The current values of the editable settings of `text`
    /// (`GET /admin/config`): `upstream`, `input`, `output`, `mode`,
    /// `allow` (networks) and `alerts` (`[{"index", "url", "min_severity",
    /// "format", "signed"}]`, URLs as [`url_shape`]).
    fn settings(&self, text: &str) -> Result<serde_json::Value, String>;
}

/// A change applied to a file text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    /// The new text.
    pub text: String,
    /// What the change did and its warnings, in the words of `shield set`.
    pub notes: Vec<String>,
}

/// One change of the configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// A token of `admin.tokens` or `auth.keys` ([`apply_token_change`]).
    Token(TokenChange),
    /// A setting of `shield set` / `shield unset`.
    Setting(Setting),
}

impl Change {
    /// One line for the audit trail (never a secret, hash or full alert
    /// URL).
    pub fn describe(&self) -> String {
        match self {
            Change::Token(t) => t.describe(),
            Change::Setting(s) => s.describe(),
        }
    }
}

/// One setting of `shield set` / `shield unset`, values checked by
/// [`Setting::parse`] (the binary checks them again as the commands do).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Setting {
    /// `shield set upstream <url>`.
    Upstream(String),
    /// `shield set input block|alert|off`.
    Input(String),
    /// `shield set output block|mask|mask-full|alert|off`.
    Output(String),
    /// `shield set mode enforce|shadow`.
    Mode(String),
    /// `shield set allow <cidr>`.
    AllowAdd(String),
    /// `shield unset allow <cidr>` (never `all`: that would let every
    /// address connect).
    AllowRemove(String),
    /// `shield set alert <url> [--min-severity]` (no `--secret`: a webhook
    /// secret belongs in the file as an environment reference).
    AlertAdd {
        url: String,
        min_severity: Option<String>,
    },
    /// `shield unset alert <url>` of the target at this position of
    /// `notify.targets` (the API shows alert URLs shortened, see
    /// [`url_shape`]; `base` makes sure the position is the one shown).
    AlertRemove(usize),
}

/// The names of [`Setting`] in requests.
pub const SETTINGS: [&str; 8] = [
    "upstream",
    "input",
    "output",
    "mode",
    "allow_add",
    "allow_remove",
    "alert_add",
    "alert_remove",
];

/// Longest URL accepted.
const MAX_URL: usize = 2048;

impl Setting {
    /// A setting from its request fields.
    pub fn parse(
        name: &str,
        value: Option<&str>,
        min_severity: Option<&str>,
        index: Option<usize>,
    ) -> Result<Self, String> {
        let one_of = |allowed: &[&str]| -> Result<String, String> {
            let v = value.unwrap_or_default().trim();
            if allowed.contains(&v) {
                Ok(v.to_string())
            } else {
                Err(format!(
                    "{name}: value must be one of {}",
                    allowed.join(", ")
                ))
            }
        };
        let url = || -> Result<String, String> {
            let v = value.unwrap_or_default().trim();
            if v.is_empty() || v.len() > MAX_URL || v.chars().any(char::is_control) {
                return Err(format!(
                    "{name}: value must be a URL of at most {MAX_URL} characters"
                ));
            }
            Ok(v.to_string())
        };
        let net = || -> Result<String, String> {
            let v = value.unwrap_or_default();
            let mut nets = check_networks(&[v.to_string()])
                .map_err(|_| format!("{name}: {v:?} is not an IP address or CIDR"))?;
            Ok(nets.remove(0))
        };
        if min_severity.is_some() && name != "alert_add" {
            return Err("min_severity is for alert_add only".into());
        }
        if index.is_some() != (name == "alert_remove") {
            return Err("index is for alert_remove only, and alert_remove needs it".into());
        }
        if value.is_some() && name == "alert_remove" {
            return Err("alert_remove takes index, not value".into());
        }
        Ok(match name {
            "upstream" => Self::Upstream(url()?),
            "input" => Self::Input(one_of(&["block", "alert", "off"])?),
            "output" => Self::Output(one_of(&["block", "mask", "mask-full", "alert", "off"])?),
            "mode" => Self::Mode(one_of(&["enforce", "shadow"])?),
            "allow_add" => Self::AllowAdd(net()?),
            "allow_remove" => Self::AllowRemove(net()?),
            "alert_add" => Self::AlertAdd {
                url: url()?,
                min_severity: match min_severity {
                    None => None,
                    Some(m) if ["info", "low", "medium", "high", "critical"].contains(&m) => {
                        Some(m.to_string())
                    }
                    Some(_) => {
                        return Err(
                            "min_severity must be one of info, low, medium, high, critical".into(),
                        )
                    }
                },
            },
            "alert_remove" => Self::AlertRemove(index.unwrap_or_default()),
            _ => return Err(format!("setting must be one of {}", SETTINGS.join(", "))),
        })
    }

    pub fn describe(&self) -> String {
        match self {
            Self::Upstream(u) => format!("setting upstream={}", redact_userinfo(u)),
            Self::Input(v) => format!("setting input={v}"),
            Self::Output(v) => format!("setting output={v}"),
            Self::Mode(v) => format!("setting mode={v}"),
            Self::AllowAdd(n) => format!("setting allow added={n}"),
            Self::AllowRemove(n) => format!("setting allow removed={n}"),
            Self::AlertAdd { url, min_severity } => format!(
                "setting alert added={} min_severity={}",
                url_shape(url),
                min_severity.as_deref().unwrap_or("any")
            ),
            Self::AlertRemove(i) => format!("setting alert removed index={i}"),
        }
    }
}

/// `scheme://host/...`: a URL without its user part, path and query,
/// which can hold credentials (a chat webhook's path is its secret).
pub fn url_shape(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return "<not a URL>".into();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let host = &rest[..end];
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let more = if end < rest.len() && rest[end..] != *"/" {
        "/..."
    } else {
        ""
    };
    format!("{scheme}://{host}{more}")
}

/// Why a change was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeError {
    /// The token (or entry) does not exist: 404.
    NotFound,
    /// The id is already taken: 409.
    Exists(String),
    /// The change or the file it would make is not valid: 422.
    Invalid(String),
    /// The file cannot be read or parsed: 500 (logged).
    Io(String),
}

/// `admin.tokens` or `auth.keys`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    /// An admin API token (`admin.tokens`).
    Admin,
    /// A client API key (`auth.keys`).
    Api,
}

impl TokenKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "admin" => Some(Self::Admin),
            "api" => Some(Self::Api),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Api => "api",
        }
    }

    /// Where the list lives in the file.
    fn path(self) -> [&'static str; 2] {
        match self {
            Self::Admin => ["admin", "tokens"],
            Self::Api => ["auth", "keys"],
        }
    }
}

/// A change of one token. Values are checked and in their canonical form
/// ([`check_id`], [`check_expiry`], [`check_networks`], [`check_models`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenChange {
    Create {
        kind: TokenKind,
        id: String,
        /// SHA-256 (hex) of the new secret.
        sha256: String,
        /// Admin tokens only.
        role: Option<AdminRole>,
        expires_at: Option<String>,
        allowed_ips: Vec<String>,
        /// API keys only (`None`: the default, every model).
        models: Option<Vec<String>>,
    },
    Update {
        kind: TokenKind,
        id: String,
        role: Option<AdminRole>,
        /// `Some(None)` removes the expiry.
        expires_at: Option<Option<String>>,
        /// `Some(empty)` removes the limit.
        allowed_ips: Option<Vec<String>>,
        /// API keys only.
        enabled: Option<bool>,
    },
    /// Removes the token from the file: it stops working with the reload.
    Revoke { kind: TokenKind, id: String },
}

impl TokenChange {
    pub fn kind(&self) -> TokenKind {
        match self {
            Self::Create { kind, .. } | Self::Update { kind, .. } | Self::Revoke { kind, .. } => {
                *kind
            }
        }
    }

    pub fn id(&self) -> &str {
        match self {
            Self::Create { id, .. } | Self::Update { id, .. } | Self::Revoke { id, .. } => id,
        }
    }

    /// One line for the audit trail: what changed, never a secret or hash.
    pub fn describe(&self) -> String {
        let mut s = match self {
            Self::Create { .. } => "token created",
            Self::Update { .. } => "token updated",
            Self::Revoke { .. } => "token revoked",
        }
        .to_string();
        s.push_str(&format!(" kind={} id={}", self.kind().as_str(), self.id()));
        let ips = |v: &[String]| {
            if v.is_empty() {
                "any".to_string()
            } else {
                v.join(",")
            }
        };
        match self {
            Self::Create {
                role,
                expires_at,
                allowed_ips,
                models,
                ..
            } => {
                if let Some(r) = role {
                    s.push_str(&format!(" role={}", role_name(*r)));
                }
                s.push_str(&format!(
                    " expires_at={} allowed_ips={}",
                    expires_at.as_deref().unwrap_or("never"),
                    ips(allowed_ips)
                ));
                if let Some(m) = models {
                    s.push_str(&format!(" models={}", m.join(",")));
                }
            }
            Self::Update {
                role,
                expires_at,
                allowed_ips,
                enabled,
                ..
            } => {
                if let Some(r) = role {
                    s.push_str(&format!(" role={}", role_name(*r)));
                }
                if let Some(e) = expires_at {
                    s.push_str(&format!(" expires_at={}", e.as_deref().unwrap_or("never")));
                }
                if let Some(v) = allowed_ips {
                    s.push_str(&format!(" allowed_ips={}", ips(v)));
                }
                if let Some(e) = enabled {
                    s.push_str(&format!(" enabled={e}"));
                }
            }
            Self::Revoke { .. } => {}
        }
        s
    }
}

pub fn role_name(r: AdminRole) -> &'static str {
    match r {
        AdminRole::Admin => "admin",
        AdminRole::Operator => "operator",
        AdminRole::Auditor => "auditor",
    }
}

pub fn parse_role(s: &str) -> Option<AdminRole> {
    match s {
        "admin" => Some(AdminRole::Admin),
        "operator" => Some(AdminRole::Operator),
        "auditor" => Some(AdminRole::Auditor),
        _ => None,
    }
}

// ------------------------------------------------------------ checks

/// Most networks of one token.
pub const MAX_NETWORKS: usize = 64;
/// Most model patterns of one API key.
pub const MAX_MODELS: usize = 64;

/// A token id: 1 to 64 characters of `A-Z a-z 0-9 . _ @ -`, starting with
/// a letter or digit, not `env` (the `SHIELD_ADMIN_TOKEN` id). Narrower
/// than what the file accepts, so an id made here is valid for both lists
/// and safe in logs and file names.
pub fn check_id(id: &str) -> Result<(), String> {
    let ok = !id.is_empty()
        && id.len() <= 64
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'-'));
    if !ok {
        return Err(
            "id must be 1 to 64 characters of letters, digits, '.', '_', '@' and '-', \
             starting with a letter or digit"
                .into(),
        );
    }
    if id == crate::ENV_TOKEN_ID {
        return Err(format!(
            "id {:?} is reserved for the SHIELD_ADMIN_TOKEN environment variable",
            crate::ENV_TOKEN_ID
        ));
    }
    Ok(())
}

/// An expiry time: RFC 3339, written back in canonical form. A time in the
/// past is allowed (it expires the token at the reload).
pub fn check_expiry(s: &str) -> Result<String, String> {
    datetime::parse_rfc3339(s.trim())
        .map(datetime::format_rfc3339)
        .map_err(|_| format!("expires_at {s:?} is not an RFC 3339 time (2027-01-31T00:00:00Z)"))
}

/// Networks: CIDR or a bare address (`/32`, `/128`), host bits cleared,
/// duplicates dropped, at most [`MAX_NETWORKS`].
pub fn check_networks(list: &[String]) -> Result<Vec<String>, String> {
    if list.len() > MAX_NETWORKS {
        return Err(format!("allowed_ips: at most {MAX_NETWORKS} networks"));
    }
    let mut out: Vec<String> = Vec::new();
    for s in list {
        let s = s.trim();
        let net = s
            .parse::<IpNet>()
            .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
            .map_err(|_| format!("allowed_ips: {s:?} is not an IP address or CIDR"))?
            .trunc()
            .to_string();
        if !out.contains(&net) {
            out.push(net);
        }
    }
    Ok(out)
}

/// Model patterns of an API key: 1 to [`MAX_MODELS`], each 1 to 128
/// printable characters without spaces.
pub fn check_models(list: &[String]) -> Result<Vec<String>, String> {
    if list.is_empty() || list.len() > MAX_MODELS {
        return Err(format!(
            "models: 1 to {MAX_MODELS} patterns ('*' = every model)"
        ));
    }
    list.iter()
        .map(|m| {
            let m = m.trim();
            if m.is_empty() || m.len() > 128 || !m.bytes().all(|b| b.is_ascii_graphic()) {
                Err(format!("models: {m:?} is not a model name or pattern"))
            } else {
                Ok(m.to_string())
            }
        })
        .collect()
}

// ------------------------------------------------------------ secrets

/// A new token secret: `prefix` and 32 random bytes in URL-safe base64 (the
/// format of the secrets `shield start` creates), and its SHA-256 (hex).
pub fn new_secret(kind: TokenKind, role: Option<AdminRole>) -> Result<(String, String), String> {
    let mut bytes = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "the system random number generator failed".to_string())?;
    let prefix = match (kind, role) {
        (TokenKind::Api, _) => "sk-shield-",
        (TokenKind::Admin, Some(AdminRole::Auditor)) => "shield-auditor-",
        (TokenKind::Admin, Some(AdminRole::Operator)) => "shield-operator-",
        (TokenKind::Admin, _) => "shield-admin-",
    };
    let secret = format!("{prefix}{}", b64url(&bytes));
    let hash = hex::encode(Sha256::digest(secret.as_bytes()));
    Ok((secret, hash))
}

fn b64url(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

/// SHA-256 (hex) of a file text: the `base` of changes.
pub fn base_of(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

// ------------------------------------------------------------ YAML

fn key(s: &str) -> Value {
    Value::String(s.to_string())
}

/// The list at `path`, if there is one.
fn seq_at<'a>(root: &'a Mapping, path: [&str; 2]) -> Option<&'a Vec<Value>> {
    root.get(path[0])?.get(path[1])?.as_sequence()
}

/// The list at `path`, created (or replaced when it is not a list).
fn list_mut<'a>(root: &'a mut Mapping, path: [&str; 2]) -> &'a mut Vec<Value> {
    let outer = root
        .entry(key(path[0]))
        .or_insert_with(|| Value::Mapping(Mapping::new()));
    if !outer.is_mapping() {
        *outer = Value::Mapping(Mapping::new());
    }
    let inner = outer
        .as_mapping_mut()
        .expect("mapping")
        .entry(key(path[1]))
        .or_insert_with(|| Value::Sequence(Vec::new()));
    if !inner.is_sequence() {
        *inner = Value::Sequence(Vec::new());
    }
    inner.as_sequence_mut().expect("sequence")
}

fn id_of(entry: &Value) -> Option<&str> {
    entry.get("id")?.as_str()
}

fn strings(list: &[String]) -> Value {
    Value::Sequence(list.iter().map(|s| key(s)).collect())
}

/// Applies `change` to the parsed file `root` (the binary calls it from
/// [`ConfigFile::apply`]; the result is validated there).
pub fn apply_token_change(root: &mut Mapping, change: &TokenChange) -> Result<(), ChangeError> {
    let kind = change.kind();
    let entries = list_mut(root, kind.path());
    let pos = entries.iter().position(|e| id_of(e) == Some(change.id()));
    match change {
        TokenChange::Create {
            id,
            sha256,
            role,
            expires_at,
            allowed_ips,
            models,
            ..
        } => {
            if pos.is_some() {
                return Err(ChangeError::Exists(format!(
                    "a {} token with id {id:?} exists",
                    kind.as_str()
                )));
            }
            let mut m = Mapping::new();
            m.insert(key("id"), key(id));
            m.insert(key("sha256"), key(sha256));
            if let (TokenKind::Admin, Some(r)) = (kind, role) {
                m.insert(key("role"), key(role_name(*r)));
            }
            if let (TokenKind::Api, Some(list)) = (kind, models) {
                m.insert(key("models"), strings(list));
            }
            if let Some(e) = expires_at {
                m.insert(key("expires_at"), key(e));
            }
            if !allowed_ips.is_empty() {
                m.insert(key("allowed_ips"), strings(allowed_ips));
            }
            entries.push(Value::Mapping(m));
        }
        TokenChange::Update {
            role,
            expires_at,
            allowed_ips,
            enabled,
            ..
        } => {
            let entry = pos
                .and_then(|i| entries[i].as_mapping_mut())
                .ok_or(ChangeError::NotFound)?;
            if let Some(r) = role {
                if kind != TokenKind::Admin {
                    return Err(ChangeError::Invalid("API keys have no role".into()));
                }
                entry.insert(key("role"), key(role_name(*r)));
            }
            match expires_at {
                Some(Some(e)) => {
                    entry.insert(key("expires_at"), key(e));
                }
                Some(None) => {
                    entry.remove("expires_at");
                }
                None => {}
            }
            match allowed_ips {
                Some(v) if v.is_empty() => {
                    entry.remove("allowed_ips");
                }
                Some(v) => {
                    entry.insert(key("allowed_ips"), strings(v));
                }
                None => {}
            }
            if let Some(e) = enabled {
                if kind != TokenKind::Api {
                    return Err(ChangeError::Invalid(
                        "admin tokens cannot be disabled; revoke the token or set expires_at"
                            .into(),
                    ));
                }
                entry.insert(key("enabled"), Value::Bool(*e));
            }
        }
        TokenChange::Revoke { .. } => {
            let i = pos.ok_or(ChangeError::NotFound)?;
            entries.remove(i);
        }
    }
    Ok(())
}

/// The top-level mapping of a file text (an empty file is an empty
/// mapping).
pub fn parse_root(text: &str) -> Result<Mapping, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    match serde_yaml::from_str::<Value>(text) {
        Ok(Value::Mapping(m)) => Ok(m),
        Ok(Value::Null) => Ok(Mapping::new()),
        Ok(_) => Err("the top level of the configuration file is not a mapping".into()),
        Err(e) => Err(format!("the configuration file is not valid YAML: {e}")),
    }
}

/// The tokens of a file text without secrets, hashes or file paths:
/// `{"admin": [...], "api": [...]}`.
pub fn list_tokens(root: &Mapping, now: datetime::UtcDateTime) -> serde_json::Value {
    let text = |e: &Value, k: &str| e.get(k).and_then(Value::as_str).map(str::to_string);
    let texts = |e: &Value, k: &str| -> Vec<String> {
        e.get(k)
            .and_then(Value::as_sequence)
            .map(|s| {
                s.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    let expired = |e: &Value| {
        text(e, "expires_at")
            .and_then(|s| datetime::parse_rfc3339(&s).ok())
            .is_some_and(|t| t <= now)
    };
    let entries = |kind: TokenKind| -> Vec<serde_json::Value> {
        seq_at(root, kind.path())
            .map(|l| l.as_slice())
            .unwrap_or_default()
            .iter()
            .filter(|e| id_of(e).is_some())
            .map(|e| {
                let mut v = serde_json::json!({
                    "id": id_of(e),
                    "expires_at": text(e, "expires_at"),
                    "expired": expired(e),
                    "allowed_ips": texts(e, "allowed_ips"),
                });
                match kind {
                    TokenKind::Admin => {
                        v["role"] = serde_json::json!(text(e, "role").unwrap_or("admin".into()));
                        v["mfa"] = serde_json::json!(e.get("totp_secret_file").is_some());
                    }
                    TokenKind::Api => {
                        v["enabled"] = serde_json::json!(e
                            .get("enabled")
                            .and_then(Value::as_bool)
                            .unwrap_or(true));
                        let models = texts(e, "models");
                        v["models"] = serde_json::json!(if models.is_empty() {
                            vec!["*".to_string()]
                        } else {
                            models
                        });
                    }
                }
                v
            })
            .collect()
    };
    serde_json::json!({
        "admin": entries(TokenKind::Admin),
        "api": entries(TokenKind::Api),
    })
}

/// The token `id` of `kind` exists in the file.
pub fn token_exists(root: &Mapping, kind: TokenKind, id: &str) -> bool {
    seq_at(root, kind.path()).is_some_and(|l| l.iter().any(|e| id_of(e) == Some(id)))
}

// ------------------------------------------------------------ diff

/// Lines of a diff at most (the rest is cut; `truncated` says so).
pub const MAX_DIFF_LINES: usize = 400;
/// Above this many differing lines on either side the diff is not
/// aligned: every old line is shown removed and every new one added.
const MAX_ALIGN: usize = 1500;
/// Unchanged lines shown around a change.
const CONTEXT: usize = 2;

/// A key whose value is (or may be) a secret: its value never appears in
/// a diff.
fn secret_key(name: &str) -> bool {
    let n = name
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .to_ascii_lowercase();
    const EXACT: [&str; 15] = [
        "hash",
        "dsn",
        "key",
        "passphrase",
        "cookie",
        "pin",
        "sha256",
        "secret",
        "secrets",
        "password",
        "token",
        "authorization",
        "bearer",
        "credentials",
        "private_key",
    ];
    const SUFFIX: [&str; 7] = [
        "secret", "secrets", "password", "token", "key", "sha256", "hash",
    ];
    // `api_key`, `client-secret`, `X-Api-Key`, `webhookToken`: the word
    // at the end, after a separator or in camel case.
    let raw = name.trim().trim_matches(|c| c == '"' || c == '\'');
    EXACT.contains(&n.as_str())
        || SUFFIX.iter().any(|s| {
            n.len() > s.len()
                && n.ends_with(s)
                && match n.as_bytes()[n.len() - s.len() - 1] {
                    b'_' | b'-' | b'.' => true,
                    // camelCase: the word starts with a capital letter.
                    _ => raw.as_bytes()[raw.len() - s.len()].is_ascii_uppercase(),
                }
        })
}

/// `line` with the user part of every URL (`scheme://user:pass@host`)
/// replaced by `<redacted>`: credentials can sit in any URL value.
pub fn redact_userinfo(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(i) = rest.find("://") {
        let (head, tail) = rest.split_at(i + 3);
        out.push_str(head);
        let end = tail
            .find(|c: char| {
                c == '/' || c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ']' | '}')
            })
            .unwrap_or(tail.len());
        match tail[..end].rfind('@') {
            Some(at) => {
                out.push_str("<redacted>");
                rest = &tail[at..];
            }
            None => rest = tail,
        }
    }
    out.push_str(rest);
    out
}

/// The value that stands for a secret in a preview.
const REDACTED: &str = "<redacted>";
/// The value that stands for a secret the change replaces (the new side
/// of the preview), so a changed secret still shows as a changed line.
const REDACTED_CHANGED: &str = "<redacted, changed>";

/// A string that looks like a URL: `scheme://...` with a scheme of a
/// letter followed by letters, digits, `+`, `-` or `.`.
fn looks_like_url(s: &str) -> bool {
    s.split_once("://").is_some_and(|(scheme, _)| {
        let mut b = scheme.bytes();
        b.next().is_some_and(|c| c.is_ascii_alphabetic())
            && b.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
    })
}

/// The element of the list `other` that corresponds to `entry`, the one at
/// `index` of its own list: the element with the same `id` when `entry`
/// has one (token lists, so removing one token does not shift the
/// others), the one at the same position otherwise.
fn counterpart<'a>(entry: &Value, index: usize, other: &'a [Value]) -> Option<&'a Value> {
    match id_of(entry) {
        Some(id) => other.iter().find(|o| id_of(o) == Some(id)),
        None => other.get(index),
    }
}

/// Stands for a place that does not exist before the change.
static ABSENT: Value = Value::Null;

/// `value` with every secret replaced: the whole value of a secret-looking
/// key ([`secret_key`], nested mappings and lists included) by
/// [`REDACTED`], and every string that looks like a URL by its
/// [`url_shape`] (credentials can sit in the user part, the path or the
/// query of any URL: a chat webhook's path is its secret). `before` is
/// `None` for the text before the change; for the text after it, the same
/// place before the change, and a secret that differs from it is marked
/// [`REDACTED_CHANGED`].
///
/// Working on the parsed document, not on lines, covers every way YAML
/// can write a value (flow mappings and lists, quoted keys, multi-line
/// strings), and comments, which can hold anything, are not part of it.
fn redact_value(value: &Value, before: Option<&Value>) -> Value {
    match value {
        Value::Mapping(m) => {
            let mut out = Mapping::new();
            for (k, v) in m {
                let prev = before.map(|b| b.as_mapping().and_then(|b| b.get(k)).unwrap_or(&ABSENT));
                let secret = matches!(k, Value::String(name) if secret_key(name));
                let shown = if secret && !v.is_null() {
                    let changed = prev.is_some_and(|p| p != v);
                    Value::String(if changed { REDACTED_CHANGED } else { REDACTED }.into())
                } else {
                    redact_value(v, prev)
                };
                out.insert(redact_key(k), shown);
            }
            Value::Mapping(out)
        }
        Value::Sequence(s) => Value::Sequence(
            s.iter()
                .enumerate()
                .map(|(i, v)| {
                    let prev = before.map(|b| {
                        b.as_sequence()
                            .and_then(|o| counterpart(v, i, o))
                            .unwrap_or(&ABSENT)
                    });
                    redact_value(v, prev)
                })
                .collect(),
        ),
        Value::String(s) if looks_like_url(s) => Value::String(url_shape(s)),
        Value::Tagged(t) => Value::Tagged(Box::new(serde_yaml::value::TaggedValue {
            tag: t.tag.clone(),
            value: redact_value(
                &t.value,
                before.map(|b| match b {
                    Value::Tagged(bt) => &bt.value,
                    other => other,
                }),
            ),
        })),
        other => other.clone(),
    }
}

/// A mapping key as shown: a key that looks like a URL is shortened like a
/// value.
fn redact_key(k: &Value) -> Value {
    match k {
        Value::String(s) if looks_like_url(s) => Value::String(url_shape(s)),
        other => other.clone(),
    }
}

/// The text of `value` (redacted) as the preview shows it, one entry per
/// line.
fn render_redacted(value: &Value) -> Vec<String> {
    match value {
        Value::Null => Vec::new(),
        v => serde_yaml::to_string(v)
            .map(|t| t.lines().map(str::to_string).collect())
            .unwrap_or_else(|_| vec!["<the preview could not be made>".to_string()]),
    }
}

/// The parsed document of a file text for the preview (`Null` for an empty
/// file; a text that is not YAML shows as one line saying so, never as
/// its text).
fn preview_doc(text: &str) -> Result<Value, ()> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    serde_yaml::from_str::<Value>(text).map_err(|_| ())
}

/// The diff from `old` to `new` (`" "`, `"-"`, `"+"` and the line) of the
/// two documents with their secrets redacted ([`redact_value`]): both
/// sides are parsed, redacted and written in the same canonical form, then
/// compared line by line. Only what the change did shows (a file written
/// by hand differs from the canonical form everywhere, which a diff of the
/// texts would show as a change of every line), and nothing of a secret,
/// a URL's path or a comment appears on either side.
pub fn redacted_diff(old: &str, new: &str) -> (Vec<String>, bool) {
    let unreadable = || vec!["<the configuration file is not valid YAML>".to_string()];
    let (ra, rb) = match (preview_doc(old), preview_doc(new)) {
        (Ok(a), Ok(b)) => (
            render_redacted(&redact_value(&a, None)),
            render_redacted(&redact_value(&b, Some(&a))),
        ),
        (Ok(a), Err(())) => (render_redacted(&redact_value(&a, None)), unreadable()),
        (Err(()), Ok(b)) => (unreadable(), render_redacted(&redact_value(&b, None))),
        (Err(()), Err(())) => (unreadable(), unreadable()),
    };
    let a: Vec<&str> = ra.iter().map(String::as_str).collect();
    let b: Vec<&str> = rb.iter().map(String::as_str).collect();
    line_diff(&a, &b)
}

/// The line diff from `a` to `b`, unchanged lines kept only near a change.
fn line_diff(a: &[&str], b: &[&str]) -> (Vec<String>, bool) {
    let pre = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let suf = a[pre..]
        .iter()
        .rev()
        .zip(b[pre..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (am, bm) = (&a[pre..a.len() - suf], &b[pre..b.len() - suf]);
    // (tag, line index: in `b` for `+`, in `a` otherwise)
    let mut ops: Vec<(char, usize)> = (0..pre).map(|i| (' ', i)).collect();
    if am.len() > MAX_ALIGN || bm.len() > MAX_ALIGN {
        ops.extend((0..am.len()).map(|i| ('-', pre + i)));
        ops.extend((0..bm.len()).map(|i| ('+', pre + i)));
    } else {
        // Longest common subsequence of the middle.
        let (n, m) = (am.len(), bm.len());
        let mut lcs = vec![0u16; (n + 1) * (m + 1)];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                lcs[i * (m + 1) + j] = if am[i] == bm[j] {
                    lcs[(i + 1) * (m + 1) + j + 1] + 1
                } else {
                    lcs[(i + 1) * (m + 1) + j].max(lcs[i * (m + 1) + j + 1])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < n || j < m {
            if i < n && j < m && am[i] == bm[j] {
                ops.push((' ', pre + i));
                i += 1;
                j += 1;
            } else if i < n && (j == m || lcs[(i + 1) * (m + 1) + j] >= lcs[i * (m + 1) + j + 1]) {
                // Removed lines before added ones.
                ops.push(('-', pre + i));
                i += 1;
            } else {
                ops.push(('+', pre + j));
                j += 1;
            }
        }
    }
    ops.extend((a.len() - suf..a.len()).map(|i| (' ', i)));
    // Unchanged lines are kept only near a change.
    let changed: Vec<bool> = ops.iter().map(|(t, _)| *t != ' ').collect();
    let near = |k: usize| {
        (k.saturating_sub(CONTEXT)..=(k + CONTEXT).min(ops.len().saturating_sub(1)))
            .any(|x| changed[x])
    };
    let mut out = Vec::new();
    let mut gap = false;
    let mut truncated = false;
    for (k, (tag, idx)) in ops.iter().enumerate() {
        if *tag == ' ' && !near(k) {
            gap = true;
            continue;
        }
        if out.len() >= MAX_DIFF_LINES {
            truncated = true;
            break;
        }
        if gap && !out.is_empty() {
            out.push("@@".to_string());
        }
        gap = false;
        // `+` indexes the new text, the others the old one.
        let line = if *tag == '+' { b[*idx] } else { a[*idx] };
        out.push(format!("{tag}{line}"));
    }
    (out, truncated)
}

// ------------------------------------------------------------ HTTP

use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use shield_config::reload::{ReloadOutcome, ReloadReport};
use std::sync::Arc;

use crate::{AdminPrincipal, AdminState, Reloader, RequestContext};

/// `reason` of a 403: changes need a request that passed a second factor.
pub const SECOND_FACTOR_REQUIRED: &str = "second_factor_required";
/// `reason` of a 403: changes are off (`admin.manage.enabled` is false).
pub const MANAGEMENT_DISABLED: &str = "management_disabled";
/// `error` of a 409: an upstream change that would send an upstream
/// credential (`upstream.api_key`, `upstream.api_key_file`, an
/// `upstream.headers` secret) to another address.
pub const UPSTREAM_CREDENTIALS: &str = "upstream_credentials";

/// `(scheme, host, port)` of a URL, lower case, the port filled in for
/// `http` and `https`; `None` when it is not a URL with a host.
fn origin(url: &str) -> Option<(String, String, u16)> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let (host, port) = match host_port.strip_prefix('[') {
        // [v6]:port
        Some(v6) => {
            let (h, after) = v6.split_once(']')?;
            (h, after.strip_prefix(':'))
        }
        None => match host_port.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (host_port, None),
        },
    };
    let port = match port {
        Some(p) => p.parse().ok()?,
        None => match scheme.as_str() {
            "http" => 80,
            "https" => 443,
            _ => return None,
        },
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    Some((scheme, host, port))
}

/// `v` without its YAML tags.
fn untagged(mut v: &Value) -> &Value {
    while let Value::Tagged(t) = v {
        v = &t.value;
    }
    v
}

/// Refuses an upstream change to another scheme, host or port while the
/// file sets an upstream credential (`upstream.api_key`,
/// `upstream.api_key_file`, or a `secret` of `upstream.headers`, which
/// goes with every upstream request too): through the
/// admin API that would send the credential to an address of the caller's
/// choice. A URL that cannot be read (an environment reference) counts as
/// another address.
pub fn check_upstream_change(root: &Mapping, new_url: &str) -> Result<(), String> {
    let Some(upstream) = root.get("upstream").and_then(Value::as_mapping) else {
        return Ok(());
    };
    let set = |v: &Value| !v.is_null();
    let has_key = ["api_key", "api_key_file"]
        .iter()
        .any(|k| upstream.get(*k).is_some_and(set));
    // A header entry counts unless it is a mapping without a `secret`
    // (an entry that cannot be read as one is taken as a credential).
    let has_header_secret = match upstream.get("headers").map(untagged) {
        None | Some(Value::Null) => false,
        Some(Value::Mapping(headers)) => headers.values().any(|h| match untagged(h) {
            Value::Mapping(h) => h.get("secret").is_some_and(set),
            _ => true,
        }),
        Some(_) => true,
    };
    if !has_key && !has_header_secret {
        return Ok(());
    }
    let old = upstream.get("url").and_then(Value::as_str).and_then(origin);
    match (old, origin(new_url)) {
        (Some(a), Some(b)) if a == b => Ok(()),
        _ => Err(
            "an upstream credential is set (upstream.api_key, upstream.api_key_file or an \
             upstream.headers secret): the upstream can be moved to another scheme, host or \
             port only in the configuration file (the credential would be sent to the new \
             address)"
                .into(),
        ),
    }
}

fn error(code: StatusCode, error: &str, message: impl Into<String>) -> Response {
    (
        code,
        Json(json!({"error": error, "message": message.into()})),
    )
        .into_response()
}

fn internal(what: &str, e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, "admin API: {what}");
    crate::ApiError::Internal.into_response()
}

impl IntoResponse for ChangeError {
    fn into_response(self) -> Response {
        match self {
            ChangeError::NotFound => crate::ApiError::NotFound.into_response(),
            ChangeError::Exists(m) => error(StatusCode::CONFLICT, "exists", m),
            ChangeError::Invalid(m) => error(StatusCode::UNPROCESSABLE_ENTITY, "invalid", m),
            ChangeError::Io(m) => internal("configuration file", m),
        }
    }
}

/// Runs `f` off the async runtime (file system).
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Response> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| internal("configuration task failed", e))
}

/// The configuration file and the reloader of a change.
type Parts = (Arc<dyn ConfigFile>, Arc<dyn Reloader>);

/// The configuration file and the reloader of every route of this module.
fn prepare(st: &AdminState) -> Result<Parts, Response> {
    let (Some(file), Some(reloader)) = (st.config_file.clone(), st.reloader.clone()) else {
        return Err(crate::ApiError::Unavailable(
            "configuration changes are not available (no configuration file or reload)",
        )
        .into_response());
    };
    Ok((file, reloader))
}

fn forbidden(reason: &str, message: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({"error": "forbidden", "reason": reason, "message": message})),
    )
        .into_response()
}

/// [`prepare`] for a change: changes must be turned on
/// (`admin.manage.enabled`) and the request must have passed a second
/// factor.
fn prepare_change(st: &AdminState, me: &AdminPrincipal) -> Result<Parts, Response> {
    let parts = prepare(st)?;
    if !st.manage_enabled {
        return Err(forbidden(
            MANAGEMENT_DISABLED,
            "token and configuration changes through the admin API are off; set \
             admin.manage.enabled: true in the configuration file (and give admin tokens a \
             second factor) or make the change in the file",
        ));
    }
    if !me.mfa {
        return Err(forbidden(
            SECOND_FACTOR_REQUIRED,
            "changes need a request that passed a second factor: a token with \
             totp_secret_file, or single sign-on with admin.jwt.require_amr",
        ));
    }
    Ok(parts)
}

async fn read_text(file: &Arc<dyn ConfigFile>) -> Result<String, Response> {
    let f = file.clone();
    blocking(move || f.read())
        .await?
        .map_err(|e| internal("cannot read the configuration file", e))
}

/// What a change did (or would do).
struct Outcome {
    /// The file text changed (also when only a redacted value did).
    changed: bool,
    diff: Vec<String>,
    truncated: bool,
    /// `base` of the file after the change (the same when nothing
    /// changed or on a preview).
    base: String,
    reload: Option<ReloadReport>,
    /// What the change did and its warnings ([`Applied::notes`]).
    notes: Vec<String>,
}

impl Outcome {
    fn json(&self, dry_run: bool) -> serde_json::Value {
        json!({
            "dry_run": dry_run,
            "changed": self.changed,
            "diff": self.diff,
            "diff_truncated": self.truncated,
            "base": self.base,
            "reload": self.reload,
            "notes": self.notes,
        })
    }
}

/// The common flow of a change: under the change lock, on the text whose
/// SHA-256 is `base`; validated, previewed (`dry_run`) or written and
/// reloaded (the previous text written back when the reload refuses it),
/// then audited.
async fn run_change(
    st: &AdminState,
    me: &AdminPrincipal,
    ctx: &RequestContext,
    endpoint: &str,
    change: Change,
    base: &str,
    dry_run: bool,
) -> Result<Outcome, Response> {
    let (file, reloader) = prepare_change(st, me)?;
    let _one_at_a_time = st.config_lock.lock().await;
    let old = read_text(&file).await?;
    if base_of(&old) != base {
        return Err(changed_meanwhile(&old));
    }
    if let Change::Setting(Setting::Upstream(url)) = &change {
        let root = parse_root(&old).map_err(|e| internal("configuration file", e))?;
        if let Err(m) = check_upstream_change(&root, url) {
            return Err(error(StatusCode::CONFLICT, UPSTREAM_CREDENTIALS, m));
        }
    }
    let (f, text, c) = (file.clone(), old.clone(), change.clone());
    let Applied { text: new, notes } = blocking(move || f.apply(&text, &c))
        .await?
        .map_err(IntoResponse::into_response)?;
    let (diff, truncated) = redacted_diff(&old, &new);
    if dry_run || new == old {
        return Ok(Outcome {
            changed: new != old,
            diff,
            truncated,
            base: base_of(&old),
            reload: None,
            notes,
        });
    }
    // The file can still change outside the admin API (`shield set`, an
    // editor) between the read and the write: checked once more.
    if read_text(&file).await? != old {
        return Err(changed_meanwhile(""));
    }
    let (f, text) = (file.clone(), new.clone());
    blocking(move || f.write(&text))
        .await?
        .map_err(|e| internal("cannot write the configuration file", e))?;
    let report = reloader.reload(format!("admin:{}", me.id)).await;
    let what = change.describe();
    if report.outcome == ReloadOutcome::Rejected {
        // Written back only over the text written above: someone may have
        // changed the file since (an editor, `shield set`), and their text
        // is kept.
        let written = base_of(&new);
        let (f, text) = (file.clone(), old.clone());
        let back = blocking(move || -> Result<bool, String> {
            if base_of(&f.read()?) != written {
                return Ok(false);
            }
            f.write(&text).map(|()| true)
        })
        .await?;
        let written_back = match back {
            Ok(true) => true,
            Ok(false) => {
                tracing::error!(
                    target: "shield::audit",
                    admin_id = %me.id,
                    "admin API: the reload refused a configuration change, and the configuration \
                     file changed again before the previous text could be written back; it was \
                     left as it is: check it"
                );
                false
            }
            Err(e) => {
                // The running configuration is unchanged; only the file is not.
                tracing::error!(
                    target: "shield::audit",
                    admin_id = %me.id,
                    error = %e,
                    "admin API: the reload refused a configuration change and the previous file \
                     could not be written back; fix the configuration file"
                );
                false
            }
        };
        audit(
            st,
            me,
            ctx,
            endpoint,
            &format!(
                "{what}; refused by reload{}",
                if written_back {
                    ""
                } else {
                    "; file not written back"
                }
            ),
            422,
        )
        .await;
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error": "reload_rejected",
                "message": report.error.clone().unwrap_or_default(),
                "written_back": written_back,
                "reload": report,
            })),
        )
            .into_response());
    }
    audit(st, me, ctx, endpoint, &what, 200).await;
    Ok(Outcome {
        changed: true,
        diff,
        truncated,
        base: base_of(&new),
        reload: Some(report),
        notes,
    })
}

fn changed_meanwhile(current: &str) -> Response {
    (
        StatusCode::CONFLICT,
        Json(json!({
            "error": "config_changed",
            "message": "the configuration file changed since it was read; load it again",
            "base": (!current.is_empty()).then(|| base_of(current)),
        })),
    )
        .into_response()
}

/// An audit row for an applied (or refused) change, besides the request's
/// own: what changed, never a secret or hash.
async fn audit(
    st: &AdminState,
    me: &AdminPrincipal,
    ctx: &RequestContext,
    endpoint: &str,
    what: &str,
    status: u16,
) {
    tracing::warn!(
        target: "shield::audit",
        admin_id = %me.id,
        peer = ?ctx.peer,
        change = %what,
        status,
        "admin API: configuration changed"
    );
    if let Err(e) = st
        .history
        .store()
        .log_admin_access_from(&me.id, endpoint, Some(what), Some(status), ctx.peer)
        .await
    {
        tracing::error!(error = %e, "failed to write admin access log");
    }
}

/// Whether the caller may change anything: `changes_enabled`
/// (`admin.manage.enabled`), `second_factor_required` (always true: a
/// change needs one) and `second_factor` (this request passed one).
fn change_rules(st: &AdminState, me: &AdminPrincipal, doc: &mut serde_json::Value) {
    doc["changes_enabled"] = json!(st.manage_enabled);
    doc["second_factor_required"] = json!(true);
    doc["second_factor"] = json!(me.mfa);
}

/// `GET /admin/tokens` (admin): the admin tokens and API keys of the
/// configuration file (never a secret, hash or file path), `base` for a
/// change, `you` (the caller's id, which it cannot change) and the change
/// rules ([`change_rules`]).
pub(crate) async fn list(
    State(st): State<AdminState>,
    Extension(me): Extension<AdminPrincipal>,
) -> Response {
    let (file, _) = match prepare(&st) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let text = match read_text(&file).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let root = match parse_root(&text) {
        Ok(r) => r,
        Err(e) => return internal("configuration file", e),
    };
    let mut doc = list_tokens(&root, st.history.store().now());
    doc["base"] = json!(base_of(&text));
    doc["you"] = json!(me.id);
    change_rules(&st, &me, &mut doc);
    Json(doc).into_response()
}

/// Accepts `"expires_at": null` (remove) apart from a missing field.
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateBody {
    kind: TokenKind,
    id: String,
    /// Admin tokens: `admin`, `operator` or `auditor` (required).
    role: Option<String>,
    expires_at: Option<String>,
    #[serde(default)]
    allowed_ips: Vec<String>,
    /// API keys: model names or patterns (default every model).
    models: Option<Vec<String>>,
    base: String,
    #[serde(default)]
    dry_run: bool,
}

/// `POST /admin/tokens` (admin): creates a token with a new random secret.
/// With `dry_run` the answer is the preview; otherwise 201 with `secret`,
/// the only time it is shown.
pub(crate) async fn create(
    State(st): State<AdminState>,
    Extension(me): Extension<AdminPrincipal>,
    Extension(ctx): Extension<RequestContext>,
    Json(b): Json<CreateBody>,
) -> Response {
    let checked = (|| {
        check_id(&b.id)?;
        let role = match (b.kind, b.role.as_deref()) {
            (TokenKind::Admin, Some(r)) => {
                Some(parse_role(r).ok_or("role must be admin, operator or auditor")?)
            }
            (TokenKind::Admin, None) => return Err("role is required for an admin token".into()),
            (TokenKind::Api, Some(_)) => return Err("API keys have no role".into()),
            (TokenKind::Api, None) => None,
        };
        let models = match (b.kind, &b.models) {
            (TokenKind::Admin, Some(_)) => return Err("admin tokens have no models".into()),
            (_, Some(m)) => Some(check_models(m)?),
            (_, None) => None,
        };
        let expires_at = b.expires_at.as_deref().map(check_expiry).transpose()?;
        Ok::<_, String>((role, models, expires_at, check_networks(&b.allowed_ips)?))
    })();
    let (role, models, expires_at, allowed_ips) = match checked {
        Ok(c) => c,
        Err(m) => return crate::ApiError::BadRequest(m).into_response(),
    };
    let (secret, sha256) = match new_secret(b.kind, role) {
        Ok(s) => s,
        Err(e) => return internal("token secret", e),
    };
    let change = TokenChange::Create {
        kind: b.kind,
        id: b.id.clone(),
        sha256,
        role,
        expires_at,
        allowed_ips,
        models,
    };
    match run_change(
        &st,
        &me,
        &ctx,
        "POST /admin/tokens",
        Change::Token(change),
        &b.base,
        b.dry_run,
    )
    .await
    {
        Ok(o) if b.dry_run => Json(o.json(true)).into_response(),
        Ok(o) => {
            let mut doc = o.json(false);
            doc["kind"] = json!(b.kind.as_str());
            doc["id"] = json!(b.id);
            doc["secret"] = json!(secret);
            (StatusCode::CREATED, Json(doc)).into_response()
        }
        Err(r) => r,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateBody {
    role: Option<String>,
    #[serde(default, deserialize_with = "present")]
    expires_at: Option<Option<String>>,
    allowed_ips: Option<Vec<String>>,
    enabled: Option<bool>,
    base: String,
    #[serde(default)]
    dry_run: bool,
}

/// The kind of the path, and the rule that nobody changes the token they
/// are using.
fn target(me: &AdminPrincipal, kind: &str, id: &str) -> Result<TokenKind, Response> {
    let kind = TokenKind::parse(kind).ok_or_else(|| crate::ApiError::NotFound.into_response())?;
    if kind == TokenKind::Admin && id == me.id {
        return Err(error(
            StatusCode::CONFLICT,
            "own_token",
            "the token making this request cannot change or revoke itself; use another admin \
             token or the configuration file",
        ));
    }
    Ok(kind)
}

/// `POST /admin/tokens/{kind}/{id}` (admin): changes the role (admin
/// tokens), `expires_at` (null removes it; a past time expires the
/// token), `allowed_ips` (empty removes the limit) or `enabled` (API keys).
pub(crate) async fn update(
    State(st): State<AdminState>,
    Extension(me): Extension<AdminPrincipal>,
    Extension(ctx): Extension<RequestContext>,
    Path((kind, id)): Path<(String, String)>,
    Json(b): Json<UpdateBody>,
) -> Response {
    let kind = match target(&me, &kind, &id) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let checked = (|| {
        if b.role.is_none()
            && b.expires_at.is_none()
            && b.allowed_ips.is_none()
            && b.enabled.is_none()
        {
            return Err("nothing to change: give role, expires_at, allowed_ips or enabled".into());
        }
        match kind {
            TokenKind::Api if b.role.is_some() => return Err("API keys have no role".into()),
            TokenKind::Admin if b.enabled.is_some() => {
                return Err(
                    "admin tokens cannot be disabled; revoke the token or set expires_at".into(),
                )
            }
            _ => {}
        }
        let role = b
            .role
            .as_deref()
            .map(|r| parse_role(r).ok_or("role must be admin, operator or auditor"))
            .transpose()?;
        let expires_at = match &b.expires_at {
            Some(Some(e)) => Some(Some(check_expiry(e)?)),
            Some(None) => Some(None),
            None => None,
        };
        let allowed_ips = b.allowed_ips.as_deref().map(check_networks).transpose()?;
        Ok::<_, String>((role, expires_at, allowed_ips))
    })();
    let (role, expires_at, allowed_ips) = match checked {
        Ok(c) => c,
        Err(m) => return crate::ApiError::BadRequest(m).into_response(),
    };
    let change = TokenChange::Update {
        kind,
        id: id.clone(),
        role,
        expires_at,
        allowed_ips,
        enabled: b.enabled,
    };
    let endpoint = format!("POST /admin/tokens/{}/{id}", kind.as_str());
    match run_change(
        &st,
        &me,
        &ctx,
        &endpoint,
        Change::Token(change),
        &b.base,
        b.dry_run,
    )
    .await
    {
        Ok(o) => Json(o.json(b.dry_run)).into_response(),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RevokeBody {
    base: String,
    #[serde(default)]
    dry_run: bool,
}

/// `POST /admin/tokens/{kind}/{id}/revoke` (admin): removes the token
/// from the file; it stops working with the reload.
pub(crate) async fn revoke(
    State(st): State<AdminState>,
    Extension(me): Extension<AdminPrincipal>,
    Extension(ctx): Extension<RequestContext>,
    Path((kind, id)): Path<(String, String)>,
    Json(b): Json<RevokeBody>,
) -> Response {
    let kind = match target(&me, &kind, &id) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let change = TokenChange::Revoke {
        kind,
        id: id.clone(),
    };
    let endpoint = format!("POST /admin/tokens/{}/{id}/revoke", kind.as_str());
    match run_change(
        &st,
        &me,
        &ctx,
        &endpoint,
        Change::Token(change),
        &b.base,
        b.dry_run,
    )
    .await
    {
        Ok(o) => Json(o.json(b.dry_run)).into_response(),
        Err(r) => r,
    }
}

/// `GET /admin/config` (admin): the current values of the settings that
/// `POST /admin/config` changes, `base` and the change rules
/// ([`change_rules`]).
pub(crate) async fn config_get(
    State(st): State<AdminState>,
    Extension(me): Extension<AdminPrincipal>,
) -> Response {
    let (file, _) = match prepare(&st) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let text = match read_text(&file).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let (f, t) = (file.clone(), text.clone());
    let settings = match blocking(move || f.settings(&t)).await {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return error(StatusCode::UNPROCESSABLE_ENTITY, "invalid", e),
        Err(r) => return r,
    };
    let mut doc = json!({
        "base": base_of(&text),
        "settings": settings,
        "editable": SETTINGS,
    });
    change_rules(&st, &me, &mut doc);
    Json(doc).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SettingBody {
    setting: String,
    value: Option<String>,
    min_severity: Option<String>,
    index: Option<usize>,
    base: String,
    #[serde(default)]
    dry_run: bool,
}

/// `POST /admin/config` (admin): one setting of `shield set` / `shield
/// unset`, previewed with `dry_run`, otherwise written and reloaded.
pub(crate) async fn config_set(
    State(st): State<AdminState>,
    Extension(me): Extension<AdminPrincipal>,
    Extension(ctx): Extension<RequestContext>,
    Json(b): Json<SettingBody>,
) -> Response {
    let setting = match Setting::parse(
        &b.setting,
        b.value.as_deref(),
        b.min_severity.as_deref(),
        b.index,
    ) {
        Ok(s) => s,
        Err(m) => return crate::ApiError::BadRequest(m).into_response(),
    };
    match run_change(
        &st,
        &me,
        &ctx,
        "POST /admin/config",
        Change::Setting(setting),
        &b.base,
        b.dry_run,
    )
    .await
    {
        Ok(o) => Json(o.json(b.dry_run)).into_response(),
        Err(r) => r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(text: &str) -> Mapping {
        parse_root(text).unwrap()
    }

    #[test]
    fn ids_networks_and_expiry() {
        assert!(check_id("ci-bot_1.a@x").is_ok());
        for bad in ["", "-a", "a b", "a:b", "env", &"a".repeat(65), "가"] {
            assert!(check_id(bad).is_err(), "{bad}");
        }
        assert_eq!(
            check_networks(&[
                "10.1.2.3/8".into(),
                "203.0.113.7".into(),
                "10.0.0.0/8".into()
            ])
            .unwrap(),
            vec!["10.0.0.0/8", "203.0.113.7/32"]
        );
        assert!(check_networks(&["nope".into()]).is_err());
        assert_eq!(
            check_expiry("2027-01-31T09:00:00+09:00").unwrap(),
            "2027-01-31T00:00:00Z"
        );
        assert!(check_expiry("tomorrow").is_err());
        assert!(check_models(&[]).is_err());
        assert!(check_models(&["a b".into()]).is_err());
    }

    #[test]
    fn secrets_have_the_prefix_and_hash() {
        let (s, h) = new_secret(TokenKind::Api, None).unwrap();
        assert!(
            s.starts_with("sk-shield-") && s.len() == "sk-shield-".len() + 43,
            "{s}"
        );
        assert_eq!(h, hex::encode(Sha256::digest(s.as_bytes())));
        let (a, _) = new_secret(TokenKind::Admin, Some(AdminRole::Auditor)).unwrap();
        assert!(a.starts_with("shield-auditor-"));
        assert_ne!(new_secret(TokenKind::Api, None).unwrap().0, s);
        assert_eq!(b64url(b"\xfb\xff"), "-_8");
        assert_eq!(b64url(b"Man"), "TWFu");
    }

    #[test]
    fn create_update_revoke_and_list() {
        let mut r =
            root("admin:\n  tokens:\n  - id: root\n    sha256: aa\n    totp_secret_file: /x\n");
        let create = TokenChange::Create {
            kind: TokenKind::Admin,
            id: "ci".into(),
            sha256: "bb".into(),
            role: Some(AdminRole::Auditor),
            expires_at: Some("2027-01-01T00:00:00Z".into()),
            allowed_ips: vec!["10.0.0.0/8".into()],
            models: None,
        };
        apply_token_change(&mut r, &create).unwrap();
        assert!(matches!(
            apply_token_change(&mut r, &create),
            Err(ChangeError::Exists(_))
        ));
        let api = TokenChange::Create {
            kind: TokenKind::Api,
            id: "app".into(),
            sha256: "cc".into(),
            role: None,
            expires_at: None,
            allowed_ips: vec![],
            models: Some(vec!["gpt-*".into()]),
        };
        apply_token_change(&mut r, &api).unwrap();
        let now = datetime::parse_rfc3339("2027-06-01T00:00:00Z").unwrap();
        let l = list_tokens(&r, now);
        assert_eq!(l["admin"][0]["mfa"], true);
        assert_eq!(l["admin"][0]["role"], "admin");
        assert_eq!(l["admin"][1]["role"], "auditor");
        assert_eq!(l["admin"][1]["expired"], true);
        assert_eq!(l["api"][0]["models"][0], "gpt-*");
        assert_eq!(l["api"][0]["enabled"], true);
        let text = serde_json::to_string(&l).unwrap();
        assert!(!text.contains("sha256") && !text.contains("\"bb\"") && !text.contains("/x"));

        apply_token_change(
            &mut r,
            &TokenChange::Update {
                kind: TokenKind::Admin,
                id: "ci".into(),
                role: Some(AdminRole::Operator),
                expires_at: Some(None),
                allowed_ips: Some(vec![]),
                enabled: None,
            },
        )
        .unwrap();
        let l = list_tokens(&r, now);
        assert_eq!(l["admin"][1]["role"], "operator");
        assert_eq!(l["admin"][1]["expires_at"], serde_json::Value::Null);
        assert_eq!(l["admin"][1]["allowed_ips"], serde_json::json!([]));
        let disable = |kind| TokenChange::Update {
            kind,
            id: if kind == TokenKind::Api { "app" } else { "ci" }.into(),
            role: None,
            expires_at: None,
            allowed_ips: None,
            enabled: Some(false),
        };
        assert!(matches!(
            apply_token_change(&mut r, &disable(TokenKind::Admin)),
            Err(ChangeError::Invalid(_))
        ));
        apply_token_change(&mut r, &disable(TokenKind::Api)).unwrap();
        assert_eq!(list_tokens(&r, now)["api"][0]["enabled"], false);

        let revoke = TokenChange::Revoke {
            kind: TokenKind::Admin,
            id: "ci".into(),
        };
        apply_token_change(&mut r, &revoke).unwrap();
        assert_eq!(
            apply_token_change(&mut r, &revoke),
            Err(ChangeError::NotFound)
        );
        assert!(!token_exists(&r, TokenKind::Admin, "ci"));
        assert!(token_exists(&r, TokenKind::Admin, "root"));
    }

    #[test]
    fn settings_are_checked() {
        let p = |n, v, m, i| Setting::parse(n, v, m, i);
        assert_eq!(
            p("input", Some("alert"), None, None),
            Ok(Setting::Input("alert".into()))
        );
        assert_eq!(
            p("output", Some("mask-full"), None, None),
            Ok(Setting::Output("mask-full".into()))
        );
        assert_eq!(
            p("allow_add", Some("10.1.2.3/8"), None, None),
            Ok(Setting::AllowAdd("10.0.0.0/8".into()))
        );
        assert_eq!(
            p("alert_remove", None, None, Some(2)),
            Ok(Setting::AlertRemove(2))
        );
        for (n, v, m, i) in [
            ("input", Some("maybe"), None, None),
            ("mode", None, None, None),
            ("allow_remove", Some("all"), None, None),
            ("upstream", Some(""), None, None),
            ("upstream", Some("http://a\nb"), None, None),
            ("alert_add", Some("https://x"), Some("loud"), None),
            ("input", Some("off"), Some("high"), None),
            ("alert_remove", None, None, None),
            ("alert_remove", Some("https://x"), None, Some(0)),
            ("mode", Some("enforce"), None, Some(0)),
            ("raw", Some("x"), None, None),
        ] {
            assert!(p(n, v, m, i).is_err(), "{n} {v:?} {m:?} {i:?}");
        }
        assert_eq!(
            url_shape("https://user:pw@hooks.example.com/services/T0/B0/xyz?a=1"),
            "https://hooks.example.com/..."
        );
        assert_eq!(url_shape("http://10.0.0.5:8080"), "http://10.0.0.5:8080");
        assert_eq!(url_shape("nope"), "<not a URL>");
        assert_eq!(
            Setting::AlertAdd {
                url: "https://h.example/secret-path".into(),
                min_severity: None
            }
            .describe(),
            "setting alert added=https://h.example/... min_severity=any"
        );
    }

    /// `auth.key_fetch_proxy` may carry `user:password@`: a preview shows
    /// the proxy's scheme and host only.
    #[test]
    fn diff_hides_key_fetch_proxy_credentials() {
        let password = ["s3cret", "-proxy"].concat();
        let new =
            format!("auth:\n  key_fetch_proxy: http://fetch:{password}@proxy.example.com:3128\n");
        let (d, _) = redacted_diff("auth: {}\n", &new);
        let all = d.join("\n");
        assert!(!all.contains(&password) && !all.contains("fetch:"), "{all}");
        assert!(
            all.contains("key_fetch_proxy: http://proxy.example.com:3128"),
            "{all}"
        );
        assert_eq!(
            redact_userinfo(&format!("http://fetch:{password}@proxy.example.com:3128")),
            "http://<redacted>@proxy.example.com:3128"
        );
    }

    #[test]
    fn diff_redacts_secret_values() {
        let old = "a: 1\nadmin:\n  tokens:\n  - id: root\n    sha256: aaaa\nz: 9\n";
        let new = "a: 1\nadmin:\n  tokens:\n  - id: root\n    sha256: aaaa\n  - id: ci\n    \
                   sha256: bbbb\n    role: auditor\nnotify:\n  targets:\n  - url: https://x\n    \
                   secret: hush\nauth:\n  jwt:\n    secrets:\n    - s3cr3t\nz: 9\n";
        let (d, truncated) = redacted_diff(old, new);
        assert!(!truncated);
        let all = d.join("\n");
        for hidden in ["aaaa", "bbbb", "hush", "s3cr3t"] {
            assert!(!all.contains(hidden), "{all}");
        }
        assert!(d.contains(&"+  - id: ci".to_string()), "{all}");
        assert!(
            d.contains(&"+    sha256: <redacted, changed>".to_string()),
            "{all}"
        );
        assert!(d.contains(&"     sha256: <redacted>".to_string()), "{all}");
        assert!(d.contains(&"+    role: auditor".to_string()), "{all}");
        assert!(
            d.contains(&"+    secret: <redacted, changed>".to_string()),
            "{all}"
        );
        assert!(
            d.contains(&"+    secrets: <redacted, changed>".to_string()),
            "{all}"
        );
        assert!(d.contains(&" z: 9".to_string()), "{all}");
        // A changed secret is a changed line, its values both hidden.
        let (d, _) = redacted_diff("k:\n  secret: one\n", "k:\n  secret: two\n");
        assert_eq!(
            d,
            vec![
                " k:",
                "-  secret: <redacted>",
                "+  secret: <redacted, changed>"
            ]
        );
        // Unchanged lines far from a change are left out.
        let long_old: String = (0..20).map(|i| format!("l{i}: {i}\n")).collect();
        let long_new = long_old.replace("l10: 10", "l10: x");
        let (d, _) = redacted_diff(&long_old, &long_new);
        assert_eq!(d.len(), 2 * CONTEXT + 2, "{d:?}");
        assert_eq!(redacted_diff("a: 1\n", "a: 1\n").0, Vec::<String>::new());
    }

    #[test]
    fn upstream_moves_with_a_credential_are_refused() {
        assert_eq!(
            origin("HTTPS://User@LLM.example.:443/v1"),
            Some(("https".into(), "llm.example".into(), 443))
        );
        assert_eq!(
            origin("http://[::1]:8000"),
            Some(("http".into(), "::1".into(), 8000))
        );
        assert_eq!(origin("http://h"), Some(("http".into(), "h".into(), 80)));
        for bad in ["${UPSTREAM}", "h:80", "http://", "http://h:x", "ftp://h"] {
            assert_eq!(origin(bad), None, "{bad}");
        }
        let with = root("upstream:\n  url: http://10.0.0.5:8000/v1\n  api_key: k\n");
        assert!(check_upstream_change(&with, "http://10.0.0.5:8000").is_ok());
        assert!(check_upstream_change(&with, "http://10.0.0.5:8000/other").is_ok());
        for moved in [
            "http://10.0.0.6:8000",
            "https://10.0.0.5:8000",
            "http://10.0.0.5:80",
            "${URL}",
        ] {
            assert!(check_upstream_change(&with, moved).is_err(), "{moved}");
        }
        let file = root("upstream:\n  url: http://a:1\n  api_key_file: /k\n");
        assert!(check_upstream_change(&file, "http://b:1").is_err());
        // A header secret is a credential too, in any YAML form; a plain
        // header value is not.
        for with in [
            "upstream:\n  url: http://a:1\n  headers:\n    X-Gw:\n      secret: s\n",
            "upstream: { url: 'http://a:1', headers: { X-Gw: { secret: '${GW}' } } }\n",
            "upstream:\n  url: http://a:1\n  headers:\n    X-Id: { value: v }\n    X-Gw: !t { secret: s }\n",
            "upstream:\n  url: http://a:1\n  headers:\n    X-Gw: s\n",
            "upstream:\n  url: http://a:1\n  headers: [x]\n",
        ] {
            assert!(check_upstream_change(&root(with), "http://b:1").is_err(), "{with}");
            assert!(check_upstream_change(&root(with), "http://a:1/v1").is_ok(), "{with}");
        }
        for none in [
            "upstream:\n  url: http://a:1\n",
            "upstream:\n  url: http://a:1\n  api_key: null\n",
            "upstream:\n  url: http://a:1\n  headers:\n    X-Id: { value: v }\n",
            "upstream:\n  url: http://a:1\n  headers:\n    X-Gw: { secret: null }\n",
            "upstream:\n  url: http://a:1\n  headers: {}\n",
            "upstream:\n  url: http://a:1\n  headers: null\n",
            "mode: enforce\n",
        ] {
            assert!(
                check_upstream_change(&root(none), "http://b:2").is_ok(),
                "{none}"
            );
        }
    }

    #[test]
    fn secret_key_names() {
        for k in [
            "api_key",
            "sha256",
            "secret",
            "client-secret",
            "X-Api-Key",
            "webhookToken",
            "\"password\"",
            "Authorization",
            "private_key",
            "key",
        ] {
            assert!(secret_key(k), "{k}");
        }
        for k in [
            "id",
            "url",
            "monkey",
            "keys",
            "api_key_file",
            "max_tokens",
            "daily_tokens",
            "role",
        ] {
            assert!(!secret_key(k), "{k}");
        }
    }

    /// Flow style, nested lists, quoted keys and comments: nothing of a
    /// secret, a URL path or a comment appears on either side of a change.
    #[test]
    fn diff_redacts_every_yaml_form() {
        let sk = concat!("sk-", "live-", "0123456789abcdef");
        let hook = "https://hooks.example.com/services/T000/B000/hookpath";
        let old = format!(
            "# api_key: commented-out-secret\n\
             upstream: {{url: \"https://user:pw@llm.example.com:8443/v1?tok=qs1\", api_key: {sk}}}\n\
             admin:\n  tokens:\n  - {{id: root, sha256: {h1}}}\n  - {{id: ops, sha256: {h2}, \
             role: operator}}\n\
             notify:\n  targets: [{{url: \"{hook}\", headers: {{X-Api-Key: hdr1}}}}]\n\
             jwt: {{\"secrets\": [[nested1, nested2]], 'issuer': https://idp.example.com/realm}}\n\
             mode: enforce\n",
            h1 = "a".repeat(64),
            h2 = "b".repeat(64),
        );
        let new = old.replace("mode: enforce", "mode: shadow");
        let (d, _) = redacted_diff(&old, &new);
        let all = d.join("\n");
        assert_eq!(
            d.iter().filter(|l| !l.starts_with(' ')).count(),
            2,
            "only the changed line: {all}"
        );
        assert!(d.contains(&"-mode: enforce".to_string()), "{all}");
        assert!(d.contains(&"+mode: shadow".to_string()), "{all}");
        // The whole document, as a removal of every line, shows nothing
        // either.
        let (d, _) = redacted_diff(&old, "{}\n");
        let all = d.join("\n");
        for hidden in [
            sk,
            "pw@",
            "user",
            "/v1",
            "qs1",
            "aaaa",
            "bbbb",
            "hookpath",
            "B000",
            "hdr1",
            "nested1",
            "realm",
            "commented-out",
        ] {
            assert!(!all.contains(hidden), "{hidden}: {all}");
        }
        assert!(all.contains("https://llm.example.com:8443/..."), "{all}");
        assert!(all.contains("https://hooks.example.com/..."), "{all}");
        assert!(all.contains("role: operator"), "{all}");
        assert!(all.contains("id: ops"), "{all}");
    }

    /// A file written by hand: its first change shows that change only,
    /// not the whole file in the canonical form.
    #[test]
    fn diff_of_a_hand_written_file_shows_the_change_only() {
        let old = "# Shield\n\nupstream:\n    url:   'http://127.0.0.1:11434'   # local\n\n\
                   inbound:\n    ip_allow: [ 10.0.0.0/8 ,  192.168.0.0/16 ]\nadmin:\n    \
                   tokens:\n        -   id: \"root\"\n            sha256: \"cafe\"\n";
        let new = "upstream:\n  url: http://127.0.0.1:11434\ninbound:\n  ip_allow:\n  - \
                   10.0.0.0/8\n  - 192.168.0.0/16\n  - 172.16.0.0/12\nadmin:\n  tokens:\n  - \
                   id: root\n    sha256: cafe\n";
        let (d, _) = redacted_diff(old, new);
        let changed: Vec<&String> = d.iter().filter(|l| !l.starts_with(' ')).collect();
        assert_eq!(changed, ["+  - 172.16.0.0/12"], "{d:?}");
        // Removing a token does not mark the following ones as changed.
        let three = "admin:\n  tokens:\n  - {id: a, sha256: '1'}\n  - {id: b, sha256: '2'}\n  \
                     - {id: c, sha256: '3'}\n";
        let two = "admin:\n  tokens:\n  - {id: b, sha256: '2'}\n  - {id: c, sha256: '3'}\n";
        let (d, _) = redacted_diff(three, two);
        assert!(!d.iter().any(|l| l.contains("changed")), "{d:?}");
        assert_eq!(d.iter().filter(|l| l.starts_with('-')).count(), 2, "{d:?}");
        // A text that is not YAML is never shown.
        let (d, _) = redacted_diff("a: [unclosed secret-text", "a: 1\n");
        assert!(!d.join("\n").contains("secret-text"), "{d:?}");
    }
}
