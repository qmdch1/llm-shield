//! Admin API (docs/04 section 6): history queries, blocks, notify targets,
//! deliveries, chain verification, metrics (JSON or Prometheus text, see
//! [`prometheus`]) and configuration reload (`POST /admin/reload`, see
//! [`Reloader`]).
//!
//! Entry point: [`router`], mounted by the binary on the separate admin
//! listener (`listen.admin`). Every API request needs `Authorization:
//! Bearer <token>` and is written to `admin_access_log`. The only requests
//! without a token are those for the files of the web console ([`console`],
//! served only when [`AdminState::with_console`] was called): the page,
//! its scripts and style sheet and its non-secret settings, which hold no
//! data.
//!
//! # Access model
//!
//! Every token ([`AdminToken`], `admin.tokens[]`) has an id (who it
//! belongs to; written to the audit trail), a role ([`AdminRole`]: `admin`
//! by default, `operator`, `auditor`), an optional expiry, optional
//! source networks and an optional second factor (a TOTP secret,
//! `totp_secret_file`, see [`totp`]). `SHIELD_ADMIN_TOKEN` is id `env`
//! ([`ENV_TOKEN_ID`]), role `admin`, no expiry, no network limit and no
//! second factor (it is the bootstrap token: give administrators tokens of
//! their own in `admin.tokens`); a configured token cannot take that id,
//! nor an id starting with `sso:` (refused like a duplicate id: the admin
//! API is not started, or the reload is rejected; the proxy keeps
//! running).
//!
//! With single sign-on (`admin.jwt`, an [`AdminSso`] given to
//! [`AdminState::with_sso`]; see [`sso`]) the API also accepts bearer
//! tokens of the organisation's identity provider: the administrator id is
//! `sso:<id claim>`, the role comes from the role claim, the token's `exp`
//! ends it.
//!
//! A request is checked in this order (each step answers on its own):
//!
//! 1. security headers on every response (outermost; the console's files
//!    keep their own `Content-Type` and security headers);
//! 2. browser signals (with the console enabled: except the console's own
//!    requests, see "Browser protection" below) and the `Host` name, then
//!    `admin.allowed_ips` against the TCP peer (`ConnectInfo`, canonical
//!    form: an IPv4-mapped IPv6 peer counts as IPv4; no `ConnectInfo` =
//!    outside): 403 `{"error":"forbidden","reason":"ip_not_allowed"}`
//!    before the token is looked at. Rejections of this step are audited
//!    at most once a minute. With the console enabled, its files
//!    (`/console`, `/console/`, the scripts, the style sheet and
//!    `/console/config.json`) are answered right after this step: no token,
//!    no audit row, no lockout count; every other path goes on to step 3;
//! 3. the failed-login lockout (429; per client, with one shared limit for
//!    the clients beyond the 4096 tracked, except this host and clients
//!    that authenticated in the last 7 days), then the token: first the admin
//!    tokens (constant time over all of them); a bearer token that is none
//!    of them goes to the single sign-on authenticator when one is set
//!    (signature, issuer, audience, `exp` / `nbf`, role mapping and
//!    `require_amr` are checked there). Unknown, missing and expired tokens
//!    and refused single sign-on tokens all get the same 401
//!    `{"error":"unauthorized"}` and count as a failed login; only the
//!    server log says that a token id expired or why a single sign-on
//!    token was refused. Expiry is compared with the clock on every
//!    request, so a token stops working at `expires_at` without a reload;
//! 4. the token's own `allowed_ips`: 403
//!    `{"error":"forbidden","reason":"token_ip_not_allowed"}`; then, for a
//!    console request (`X-Shield-Console`) while the console is served with
//!    an idle limit, the server's idle clock of the console session
//!    ([`idle`]): 401 `{"error":"console_idle"}` (the session ended, and
//!    with it the token's second-factor session from that address) or
//!    `{"error":"console_session_required"}` (no session id); neither
//!    counts as a failed login;
//! 5. the second factor of a token with a `totp_secret_file`: the request
//!    needs a one-time code in `X-Shield-OTP: 123456` ([`OTP_HEADER`];
//!    RFC 6238: HMAC-SHA1, 6 digits, 30 s; the current step and one either
//!    side are accepted), unless a session exists (below). No code and no
//!    session: 401 `{"error":"otp_required"}` (not a failed login). A
//!    wrong, malformed or already used code: 401 `{"error":"otp_invalid"}`,
//!    counted as a failed login (10 a minute, then 429), so codes cannot be
//!    guessed. Wrong and already used codes are also counted per token,
//!    from every address together: 10 within a minute lock the token's
//!    codes out for a minute (doubling for repeats, at most 15 minutes,
//!    until a code is accepted): a request with a code of that token is
//!    then answered 429 `{"error":"too many failed authentication
//!    attempts","reason":"otp_locked"}` with `Retry-After` and the code is
//!    not checked, so
//!    guesses spread over many addresses gain nothing. Open sessions, other
//!    tokens and requests without a code are not affected. A token whose
//!    secret file cannot be used: 401
//!    `{"error":"otp_unavailable"}` (not a failed login; the token is never
//!    accepted with one factor). Neither `SHIELD_ADMIN_TOKEN` nor single
//!    sign-on tokens have this step (the identity provider enforces its
//!    own second factor; `admin.jwt.require_amr` makes Shield insist on
//!    it);
//! 6. the role: 403 `{"error":"forbidden","reason":"insufficient_role",
//!    "required_role":"operator","role":"auditor"}`.
//!
//! Requests refused in 4 to 6 are authenticated: they are written to
//! `admin_access_log` with the token id, status 403 (401 for step 5) and a
//! `query` that starts with `denied token_ip_not_allowed`, `denied
//! console_idle`, `denied console_session_required`, `denied
//! otp_required`, `denied otp_invalid`, `denied otp_locked` (status 429),
//! `denied otp_unavailable` or
//! `denied insufficient_role: required=<role> role=<role>` (followed by
//! `; query=<the request's query>` when it had one). Rows of
//! unauthenticated requests use the admin id `-`, so "admin id not `-`
//! and a query starting with `denied `" are exactly the denied requests.
//!
//! One-time codes are single use per token: the last accepted step of
//! every token id is remembered and a code of that step or an earlier one
//! is refused (replay), also across reloads. An accepted code opens a
//! session for the pair (token id, canonical client address) that lasts
//! `admin.mfa.session_minutes` (default 15) from the code's acceptance:
//! within it requests of that token from that address need no code. It is
//! not extended by use, only by a new code; a request that carries a code
//! is always checked, also within a session. A session ends early when the
//! token or its secret is replaced (reload) or the clock goes back; a
//! request without `ConnectInfo` never gets a session (every request then
//! needs a new code). At most 1024 sessions are held (expired ones are
//! dropped first, then the oldest).
//!
//! A session also ends on request: `POST /admin/session/end` (any role;
//! the console's sign-out) ends the session of the calling token from the
//! calling address and answers 200 `{"ended": true}`, or `{"ended":
//! false}` when there was none (a token without a second factor,
//! `SHIELD_ADMIN_TOKEN`, a single sign-on token, a request without
//! `ConnectInfo`). It is checked and audited like every state-changing
//! request: a session that is already over never gets there, the request
//! is refused with 401 `otp_required` like any other without a code (the
//! caller takes that as "already ended"); when the audit row cannot be
//! written it is refused with 503 and the session lasts until its normal
//! end. A request that carries a code opens the session with it and then
//! ends it. The token's sessions from other addresses, other tokens'
//! sessions and the record of used codes stay: the code that opened the
//! session cannot open another one, so the next request of that token
//! from that address needs the next code.
//!
//! With `admin.mfa.single_session` a token holds a session from one
//! address at a time: an accepted code ends the token's sessions from
//! every other address (a code accepted without `ConnectInfo`: from every
//! address; logged at warning level with the addresses), and the earlier
//! place gets `otp_required` on its next request. When the setting is
//! turned on by a reload while a token holds sessions from several
//! addresses, only the most recent one stays (the others end at their next
//! request). A wrong code ends nothing. Reloaded with the rest of
//! `admin.mfa`. The secret is read when the access set
//! is built (start and reload), so replacing the file and reloading
//! rotates it. A `totp_secret_file` that is missing, unreadable, writable
//! by group or others (readable is accepted with a warning, like the audit
//! chain keys), not base32 or shorter than 16 bytes: at start-up
//! ([`AdminState::with_access_config`]) the token is installed refused
//! (`otp_unavailable`) while the other tokens work, the problem is logged
//! and returned by [`AdminState::with_access_config_report`] /
//! [`AdminAccessHandle::mfa_problems`]; a reload with such a file is
//! rejected ([`AdminAccessHandle::prepare_config`]) and the running set
//! stays.
//!
//! Roles nest (auditor < operator < admin); the table is
//! [`rbac::PERMISSIONS`], exhaustive and deny by default (a route or method
//! without an entry needs `admin`):
//!
//! - auditor: every `GET` except the stored raw request of an event (also
//!   `GET /admin/whoami`, the access records of `GET /admin/requests`),
//!   `POST /admin/audit/verify` (verification against a supplied
//!   checkpoint) and `POST /admin/session/end` (ending one's own
//!   second-factor session: it only takes access away);
//! - operator: also creating, revoking, releasing and forgiving blocks,
//!   retrying deliveries, testing a notify target and `POST /admin/reload`;
//! - admin: everything, also creating / changing / deleting notify targets,
//!   `POST /admin/audit/checkpoint` and `GET /admin/events/{id}/raw` (what
//!   a client sent, kept with `history.store_raw`: it can hold personal
//!   data).
//!
//! `GET /admin/whoami` (any role) answers `{"id", "role", "expires_at"
//! (RFC 3339 or null), "mfa", "permissions", "previous_access"}` and, when
//! the request was accepted in a second-factor session (or opened one),
//! `"mfa_session_expires_at"` (RFC 3339). `previous_access` is `{"ts":
//! <RFC 3339 UTC>, "client_ip": <canonical address, or null without
//! ConnectInfo>}` of the same administrator id's (token id or `sso:<id>`)
//! authenticated request before this one, from any address, or null when
//! there was none since the admin API started. Every request that passes
//! authentication (token, its networks, second factor) updates it, also
//! one the role then refuses; refused tokens, codes and networks never do.
//! It is kept in memory only (no database query, never fails), for at most
//! 4096 ids (the id used longest ago is forgotten first), and is empty
//! after a restart. `mfa` is true for a token with a
//! `totp_secret_file` and for a single sign-on administrator whose token
//! passed `admin.jwt.require_amr`; for single sign-on `expires_at` is the
//! token's `exp`. `permissions` lists what the token may do as `"METHOD
//! /route/template"` strings in table order, e.g.
//! `"GET /admin/events/{id}"`, `"POST /admin/reload"`. Below the admin role
//! `GET /admin/notify/targets` shows target URLs as `scheme://host/...`.
//!
//! Every request also produces one [`AdminAuditRecord`] for an
//! [`AdminAuditSink`] when one is set ([`AdminState::with_audit_sink`]),
//! after the response status is known: `allowed` (the handler ran or the
//! audit log refused a state-changing request), `denied` (steps 4 to 6,
//! with the admin id), `unauthenticated` (401 / 429 of step 3) and
//! `rejected` (step 2); the last two are rate limited like their
//! `admin_access_log` rows. A record never holds a token, an
//! `Authorization` value or a one-time code. Rows and records keep the
//! request's path and query with every byte outside printable ASCII
//! percent-encoded (a path may carry UTF-8 the client chose, such as bidi
//! overrides); rows of requests refused before authentication keep at
//! most 120 printable characters of the path.
//!
//! Browser protection (D106), checked before the token and for every
//! request: the API is not for browsers, so a request with a browser
//! signal (`Origin`, `Sec-Fetch-*`, a `Mozilla/` user agent, `Referer`,
//! `Cookie`, ... see [`shield_core::browser`]) gets 403
//! `{"error":"forbidden","reason":"browser_request"}`, and so does a
//! request whose `Host` / `:authority` is not an IP literal, `localhost` /
//! `*.localhost`, a single-label name, the machine's host name or an
//! [`AdminState::with_allowed_hosts`] entry (`host_not_allowed`; DNS
//! rebinding). No CORS header is ever sent; preflights (`OPTIONS` with
//! `Origin`) get 403.
//!
//! The web console is the one exception to the browser-signal rule, and
//! only when it is enabled ([`AdminState::with_console`],
//! `admin.console.enabled`). A request with a browser signal then passes
//! that rule when [`console::browser_request_allowed`] recognises it as
//! one of the console's own requests, from Fetch Metadata that scripts
//! cannot set:
//!
//! - the navigation to the page: `GET /console` or `/console/` with
//!   `Sec-Fetch-Mode: navigate`, `Sec-Fetch-Dest: document` and
//!   `Sec-Fetch-Site: none` (typed address, bookmark) or `same-origin`;
//! - the page's scripts and style sheet: `GET` with `Sec-Fetch-Site:
//!   same-origin` and the `Sec-Fetch-Dest` of that file;
//! - the page's API calls: `GET` or `POST` to `/admin/*` (and `GET
//!   /console/config.json`) with `Sec-Fetch-Site: same-origin`,
//!   `Sec-Fetch-Mode` `same-origin` or `cors`, `Sec-Fetch-Dest: empty` and
//!   `X-Shield-Console: 1` ([`console::CONSOLE_HEADER`]; another origin
//!   cannot add it without a preflight, which is refused);
//!
//! on all three an `Origin`, when present, must name the request's own
//! host and port, and each of these headers must appear once. Everything
//! else with a browser signal stays refused exactly as without the
//! console: links and frames from other sites, cross-site and same-site
//! fetches, `no-cors` requests (images, forms), navigations to `/admin/*`,
//! preflights, `PATCH` / `DELETE`, other console paths, and every request
//! without `Sec-Fetch-Site` (browsers send Fetch Metadata only over HTTPS
//! or to loopback; old browsers not at all). The exception never relaxes
//! anything else: the `Host` names and `admin.allowed_ips` are checked
//! for the console's requests as for all others, and its API calls take
//! steps 3 to 6 like any client (lockout, token, the token's networks,
//! second factor, role) and are audited the same way. Without the console
//! [`console::browser_request_allowed`] is never called. The binary must
//! not enable the console on a listener [`console::serve_check`] refuses
//! (a non-loopback address without `admin.tls`).
//!
//! Every response (including 401/403/404) carries `Cache-Control: no-store`
//! and `X-Content-Type-Options: nosniff`, and every API response a
//! non-HTML `Content-Type` (D105). The console's files are HTML,
//! JavaScript, CSS and JSON with a `Content-Security-Policy` that allows
//! nothing but the listener's own scripts, style sheet and API
//! (`default-src 'none'`, no inline code, `frame-ancestors 'none'`),
//! `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and
//! `Cross-Origin-Resource-Policy` / `Cross-Origin-Opener-Policy:
//! same-origin`.
//!
//! Token rotation without a restart: the accepted tokens (with their
//! roles, expiry, networks and TOTP secrets), the `Host` names,
//! `admin.allowed_ips`, `admin.mfa` (`session_minutes`, `single_session`)
//! and the single sign-on
//! authenticator live behind one `ArcSwap` ([`AdminAccessHandle`]) that a
//! configuration reload replaces in one step (`admin.tokens`,
//! `admin.allowed_hosts`, `admin.allowed_ips`, `admin.mfa`;
//! [`AdminAccessHandle::prepare_config`]; `admin.jwt` with
//! [`AdminAccessHandle::set_sso`]). Each request
//! loads it once, when it is checked: a request already authenticated
//! finishes normally, the next request is checked against the new set (a
//! removed token gets 401 from then on). Tokens added in code rather than
//! from the configuration ([`AdminState::with_token`], e.g.
//! `SHIELD_ADMIN_TOKEN`) are kept by a reload.
#![forbid(unsafe_code)]

pub mod console;
pub mod export;
pub mod halts;
pub mod idle;
pub mod manage;
pub mod prometheus;
pub mod rbac;
pub mod sso;
pub mod totp;

pub use sso::{AdminSso, SsoAdmin, SsoFuture};

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use axum::extract::{ConnectInfo, Extension, MatchedPath, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use shield_block::AutoBlock;
use shield_config::reload::{ReloadOutcome, ReloadReport, ReloadStats};
pub use shield_config::AdminRole;
use shield_config::{AdminConfig, AdminTokenConfig};
use shield_core::browser::{browser_signal, system_hostnames, HostRule};
use shield_core::datetime::{self, Rfc3339, SignedDuration, UtcDateTime};
use shield_core::{
    Action, AdminAuditOutcome, AdminAuditRecord, AdminAuditSink, BlockInfo, EventKind, Principal,
    SecurityEvent, Severity, Source, Stage,
};
use shield_history::{
    BlockOp, EventFilter, HistoryError, HistorySink, LogThrottle, NewTarget, RequestLogFilter,
    StatsGroup, TargetPatch, VerifyError,
};
use shield_notify::{vet_target_url, Notifier, SystemLookup, UrlPolicy, VetError};
use subtle::ConstantTimeEq;

/// Runs configuration reloads for `POST /admin/reload` (the binary
/// implements it; SIGHUP goes through the same implementation, and
/// concurrent reloads are serialised there).
pub trait Reloader: Send + Sync + 'static {
    /// Re-reads and applies the configuration file. `trigger` names who
    /// asked (`admin:<token id>`).
    fn reload(&self, trigger: String) -> Pin<Box<dyn Future<Output = ReloadReport> + Send>>;
    /// Reload counters for `/admin/metrics`.
    fn stats(&self) -> ReloadStats;
}

/// Token id of `SHIELD_ADMIN_TOKEN`; a configured token cannot take it.
pub const ENV_TOKEN_ID: &str = "env";

/// One accepted admin token, stored only as its SHA-256, with its role,
/// optional expiry, optional source networks and optional second factor.
#[derive(Clone)]
pub struct AdminToken {
    pub id: String,
    sha256: [u8; 32],
    role: AdminRole,
    expires_at: Option<UtcDateTime>,
    allowed_ips: Vec<IpNet>,
    factor: Factor,
}

/// The second factor of a token.
#[derive(Clone)]
enum Factor {
    /// None: the bearer token alone.
    None,
    /// A one-time code (`totp_secret_file`).
    Totp(Arc<totp::TotpSecret>),
    /// `totp_secret_file` is set but cannot be used (the reason): the token
    /// is refused until it is fixed, never accepted with one factor.
    Unusable(Arc<str>),
    /// Checked by the identity provider (single sign-on with
    /// `admin.jwt.require_amr`).
    External,
}

impl std::fmt::Debug for AdminToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminToken")
            .field("id", &self.id)
            .field("role", &self.role)
            .field("expires_at", &self.expires_at.map(Rfc3339))
            .field("allowed_ips", &self.allowed_ips)
            .field("mfa", &self.has_mfa())
            .finish_non_exhaustive()
    }
}

impl AdminToken {
    /// From a plaintext token (hashed immediately; the plaintext is not
    /// kept). Role `admin`, no expiry, no network limit.
    pub fn from_plain(id: impl Into<String>, token: &str) -> Self {
        Self {
            id: id.into(),
            sha256: Sha256::digest(token.as_bytes()).into(),
            role: AdminRole::Admin,
            expires_at: None,
            allowed_ips: Vec::new(),
            factor: Factor::None,
        }
    }

    /// The administrator of a single sign-on token (never in the token
    /// set: it cannot be presented as a static token).
    fn sso(a: SsoAdmin) -> Self {
        Self {
            id: a.id,
            sha256: [0; 32],
            role: a.role,
            expires_at: a.expires_at,
            allowed_ips: Vec::new(),
            factor: if a.mfa {
                Factor::External
            } else {
                Factor::None
            },
        }
    }

    /// From a pre-hashed token: 64 hex chars of SHA-256(token)
    /// (the `admin.tokens[].sha256` config format). Role `admin`, no
    /// expiry, no network limit.
    pub fn from_sha256_hex(id: impl Into<String>, sha256_hex: &str) -> Result<Self, String> {
        let id = id.into();
        let bytes = hex::decode(sha256_hex.trim())
            .map_err(|_| format!("admin token {id:?}: sha256 must be hex"))?;
        let sha256: [u8; 32] = bytes
            .try_into()
            .map_err(|_| format!("admin token {id:?}: sha256 must be 32 bytes (64 hex chars)"))?;
        if id.is_empty() {
            return Err("admin token id must not be empty".into());
        }
        Ok(Self {
            id,
            sha256,
            role: AdminRole::Admin,
            expires_at: None,
            allowed_ips: Vec::new(),
            factor: Factor::None,
        })
    }

    /// From an `admin.tokens[]` entry (all fields). The TOTP secret is
    /// read from `totp_secret_file` now; a file that cannot be used does
    /// not make this fail: the token is built refused (see
    /// [`AdminToken::totp_problem`]), never with one factor.
    pub fn from_config(t: &AdminTokenConfig) -> Result<Self, String> {
        let token = Self::from_sha256_hex(t.id.clone(), &t.sha256)?
            .with_role(t.role)
            .with_expiry(t.expires_at)
            .with_allowed_ips(t.allowed_ips.iter().copied());
        Ok(match &t.totp_secret_file {
            None => token,
            Some(path) => match totp::load_secret_file(path) {
                Ok(secret) => token.with_totp(secret),
                Err(e) => {
                    let why = format!(
                        "admin token {:?}: totp_secret_file: {e}; the token is refused until the \
                         file is fixed",
                        t.id
                    );
                    Self {
                        factor: Factor::Unusable(why.into()),
                        ..token
                    }
                }
            },
        })
    }

    /// Requires a one-time code of `secret` besides the token (see the
    /// crate docs, step 5).
    pub fn with_totp(mut self, secret: totp::TotpSecret) -> Self {
        self.factor = Factor::Totp(Arc::new(secret));
        self
    }

    /// The token has a second factor: a TOTP secret (also one that cannot
    /// be used: such a token is refused), or for a single sign-on
    /// administrator the identity provider's (`admin.jwt.require_amr`).
    pub fn has_mfa(&self) -> bool {
        !matches!(self.factor, Factor::None)
    }

    /// Why the token's `totp_secret_file` cannot be used (the token is
    /// refused until it is fixed); `None` when it can or there is none.
    pub fn totp_problem(&self) -> Option<&str> {
        match &self.factor {
            Factor::Unusable(why) => Some(why),
            _ => None,
        }
    }

    pub fn with_role(mut self, role: AdminRole) -> Self {
        self.role = role;
        self
    }

    /// The token stops working at `at` (`None`: never).
    pub fn with_expiry(mut self, at: Option<UtcDateTime>) -> Self {
        self.expires_at = at;
        self
    }

    /// Networks the token may be used from (empty: no limit of its own).
    pub fn with_allowed_ips(mut self, nets: impl IntoIterator<Item = IpNet>) -> Self {
        self.allowed_ips = nets.into_iter().map(|n| canonical_net(n).trunc()).collect();
        self
    }

    pub fn role(&self) -> AdminRole {
        self.role
    }

    pub fn expires_at(&self) -> Option<UtcDateTime> {
        self.expires_at
    }

    pub fn allowed_ips(&self) -> &[IpNet] {
        &self.allowed_ips
    }

    /// Expired at `now` (`expires_at <= now`).
    pub fn is_expired(&self, now: UtcDateTime) -> bool {
        self.expires_at.is_some_and(|e| e <= now)
    }
}

/// An IPv4-mapped IPv6 network (`::ffff:10.0.0.0/104`) as the IPv4
/// network it denotes, so it matches canonical (IPv4) peers.
fn canonical_net(n: IpNet) -> IpNet {
    if let IpNet::V6(v6) = n {
        if let Some(v4) = v6.addr().to_ipv4_mapped() {
            if v6.prefix_len() >= 96 {
                if let Ok(net) = ipnet::Ipv4Net::new(v4, v6.prefix_len() - 96) {
                    return IpNet::V4(net);
                }
            }
        }
    }
    n
}

/// `peer` (canonical form) is in one of `nets`. An unknown peer (no
/// `ConnectInfo`) is in none: fail closed.
fn ip_allowed(nets: &[IpNet], peer: Option<IpAddr>) -> bool {
    peer.is_some_and(|p| {
        let p = p.to_canonical();
        nets.iter().any(|n| n.contains(&p))
    })
}

/// Checks configured tokens (ids unique, not [`ENV_TOKEN_ID`], not
/// starting with [`sso::SSO_ID_PREFIX`]).
fn check_configured(tokens: &[AdminToken], taken: &[&AdminToken]) -> Result<(), String> {
    for (i, t) in tokens.iter().enumerate() {
        if t.id == ENV_TOKEN_ID {
            return Err(format!(
                "admin token id {ENV_TOKEN_ID:?} is reserved for the SHIELD_ADMIN_TOKEN \
                 environment variable; give the token another id"
            ));
        }
        if t.id.starts_with(sso::SSO_ID_PREFIX) {
            return Err(format!(
                "admin token id {:?}: ids starting with {:?} are reserved for single sign-on \
                 administrators (admin.jwt); give the token another id",
                t.id,
                sso::SSO_ID_PREFIX
            ));
        }
        if tokens[..i]
            .iter()
            .chain(taken.iter().copied())
            .any(|x| x.id == t.id)
        {
            return Err(format!("duplicate admin token id {:?}", t.id));
        }
    }
    Ok(())
}

/// Who may use the admin API: the accepted tokens (hashed; none = every
/// request is rejected, the API is never open by default), the extra
/// accepted `Host` names (exact or `*.suffix`) besides IP literals,
/// `localhost`, single-label names and the machine's host names, e.g. a
/// DNS name of a reverse proxy in front of the admin API, and the source
/// networks (`admin.allowed_ips`).
#[derive(Debug, Clone)]
struct AdminAccess {
    /// Added in code ([`AdminState::with_token`],
    /// [`AdminState::with_token_sha256`], [`AdminState::with_admin_token`]):
    /// kept by reloads.
    fixed: Vec<AdminToken>,
    /// From the configuration (`admin.tokens`,
    /// [`AdminState::with_hashed_tokens`], [`AdminState::with_access_config`]):
    /// replaced by reloads.
    configured: Vec<AdminToken>,
    allowed_hosts: Vec<String>,
    /// `allowed_hosts` plus the built-in names, compiled.
    hosts: HostRule,
    /// `admin.allowed_ips` (canonical; empty = any address).
    allowed_ips: Vec<IpNet>,
    /// `admin.mfa.session_minutes`.
    mfa_session_minutes: u32,
    /// `admin.mfa.single_session`: one second-factor session per token.
    mfa_single_session: bool,
    /// Single sign-on (`admin.jwt`), asked for bearer tokens that match no
    /// token.
    sso: SsoSlot,
}

/// The single sign-on authenticator, if any.
#[derive(Clone, Default)]
struct SsoSlot(Option<Arc<dyn AdminSso>>);

impl std::fmt::Debug for SsoSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() { "Some(..)" } else { "None" })
    }
}

impl AdminAccess {
    fn new(
        fixed: Vec<AdminToken>,
        configured: Vec<AdminToken>,
        allowed_hosts: Vec<String>,
        allowed_ips: Vec<IpNet>,
    ) -> Self {
        let mut hosts = HostRule::new(true);
        for h in system_hostnames().iter().chain(&allowed_hosts) {
            hosts.add(h);
        }
        Self {
            fixed,
            configured,
            allowed_hosts,
            hosts,
            allowed_ips: allowed_ips
                .into_iter()
                .map(|n| canonical_net(n).trunc())
                .collect(),
            mfa_session_minutes: shield_config::AdminMfaConfig::default().session_minutes,
            mfa_single_session: shield_config::AdminMfaConfig::default().single_session,
            sso: SsoSlot::default(),
        }
    }

    /// `self` with the `Host` rule and networks compiled again (after a
    /// change of the lists).
    fn rebuilt(self) -> Self {
        Self {
            mfa_session_minutes: self.mfa_session_minutes,
            mfa_single_session: self.mfa_single_session,
            sso: self.sso,
            ..Self::new(
                self.fixed,
                self.configured,
                self.allowed_hosts,
                self.allowed_ips,
            )
        }
    }

    fn tokens(&self) -> impl Iterator<Item = &AdminToken> {
        self.fixed.iter().chain(&self.configured)
    }

    /// `peer` passes `admin.allowed_ips`.
    fn peer_allowed(&self, peer: Option<IpAddr>) -> bool {
        self.allowed_ips.is_empty() || ip_allowed(&self.allowed_ips, peer)
    }
}

/// Swaps the admin tokens, `Host` names and source networks of a running
/// admin API (configuration reload; see the crate docs). Cheap to clone.
#[derive(Clone)]
pub struct AdminAccessHandle(Arc<ArcSwap<AdminAccess>>);

/// A checked token set, host list and network list, ready for
/// [`AdminAccessHandle::install`].
pub struct PreparedAccess {
    configured: Vec<AdminToken>,
    allowed_hosts: Vec<String>,
    /// `None`: keep the running `admin.allowed_ips`
    /// ([`AdminAccessHandle::prepare`] does not know them).
    allowed_ips: Option<Vec<IpNet>>,
    /// `None`: keep the running `admin.mfa.session_minutes`.
    mfa_session_minutes: Option<u32>,
    /// `None`: keep the running `admin.mfa.single_session`.
    mfa_single_session: Option<bool>,
    /// Tokens whose second factor cannot be used (they are refused).
    problems: Vec<String>,
}

impl PreparedAccess {
    /// Configured tokens whose `totp_secret_file` cannot be used, one
    /// line each (the token id, the file, why). Such a token is installed
    /// refused, never with one factor. Always empty for a set from
    /// [`AdminAccessHandle::prepare_config`], which refuses these.
    pub fn mfa_problems(&self) -> &[String] {
        &self.problems
    }

    /// No token at all would be accepted after the install (the
    /// configuration lists none and none was added in code).
    pub fn locks_out(&self, handle: &AdminAccessHandle) -> bool {
        self.configured.is_empty() && handle.0.load().fixed.is_empty()
    }

    /// Ids of configured tokens already expired at `now` (they are
    /// installed but never accepted).
    pub fn expired_ids(&self, now: UtcDateTime) -> Vec<String> {
        self.configured
            .iter()
            .filter(|t| t.is_expired(now))
            .map(|t| t.id.clone())
            .collect()
    }
}

impl AdminAccessHandle {
    /// Checks the configured tokens as `(id, sha256_hex)` pairs (role
    /// `admin`, no expiry, no network limit; ids unique, not `env`) and
    /// the `admin.allowed_hosts` list, without applying anything. The
    /// running `admin.allowed_ips` are kept by the install; use
    /// [`AdminAccessHandle::prepare_config`] for the whole `admin` section.
    pub fn prepare<I, A, B>(
        &self,
        tokens: I,
        allowed_hosts: &[String],
    ) -> Result<PreparedAccess, String>
    where
        I: IntoIterator<Item = (A, B)>,
        A: Into<String>,
        B: AsRef<str>,
    {
        let configured = tokens
            .into_iter()
            .map(|(id, h)| AdminToken::from_sha256_hex(id, h.as_ref()))
            .collect::<Result<Vec<_>, _>>()?;
        check_configured(&configured, &[])?;
        Ok(PreparedAccess {
            configured,
            allowed_hosts: allowed_hosts.to_vec(),
            allowed_ips: None,
            mfa_session_minutes: None,
            mfa_single_session: None,
            problems: Vec::new(),
        })
    }

    /// Checks the whole access part of the `admin` section: `tokens` (all
    /// fields: role, expiry, networks, the TOTP secret read from
    /// `totp_secret_file`; ids unique, not `env`, not `sso:...`),
    /// `allowed_hosts`, `allowed_ips`, `mfa.session_minutes` and
    /// `mfa.single_session`, without applying anything. A `totp_secret_file` that cannot be used is an
    /// error (a reload with it is rejected and the running set stays).
    pub fn prepare_config(&self, admin: &AdminConfig) -> Result<PreparedAccess, String> {
        let p = self.prepare_config_lenient(admin)?;
        if !p.problems.is_empty() {
            return Err(p.problems.join("; "));
        }
        Ok(p)
    }

    /// [`AdminAccessHandle::prepare_config`], except that tokens whose
    /// `totp_secret_file` cannot be used are kept, refused, and listed in
    /// [`PreparedAccess::mfa_problems`] (start-up: the other tokens work).
    fn prepare_config_lenient(&self, admin: &AdminConfig) -> Result<PreparedAccess, String> {
        let configured = admin
            .tokens
            .iter()
            .map(AdminToken::from_config)
            .collect::<Result<Vec<_>, _>>()?;
        check_configured(&configured, &[])?;
        let problems = configured
            .iter()
            .filter_map(|t| t.totp_problem().map(str::to_string))
            .collect();
        Ok(PreparedAccess {
            configured,
            allowed_hosts: admin.allowed_hosts.clone(),
            allowed_ips: Some(admin.allowed_ips.clone()),
            mfa_session_minutes: Some(admin.mfa.session_minutes),
            mfa_single_session: Some(admin.mfa.single_session),
            problems,
        })
    }

    /// Publishes a prepared token set, host list and network list (one
    /// atomic swap; the tokens added in code and the single sign-on
    /// authenticator are kept). Requests checked from now on use it; a
    /// request already authenticated finishes normally.
    pub fn install(&self, p: PreparedAccess) {
        let cur = self.0.load();
        let allowed_ips = p.allowed_ips.unwrap_or_else(|| cur.allowed_ips.clone());
        let fixed = cur.fixed.clone();
        let mut next = AdminAccess::new(fixed, p.configured, p.allowed_hosts, allowed_ips);
        next.mfa_session_minutes = p.mfa_session_minutes.unwrap_or(cur.mfa_session_minutes);
        next.mfa_single_session = p.mfa_single_session.unwrap_or(cur.mfa_single_session);
        next.sso = cur.sso.clone();
        self.0.store(Arc::new(next));
    }

    /// Replaces the single sign-on authenticator (`None`: off). For a
    /// reload that changes `admin.jwt`; like [`AdminAccessHandle::install`]
    /// it must not run concurrently with another change of the set.
    pub fn set_sso(&self, sso: Option<Arc<dyn AdminSso>>) {
        self.update(|a| a.sso = SsoSlot(sso));
    }

    /// Single sign-on is on.
    pub fn has_sso(&self) -> bool {
        self.0.load().sso.0.is_some()
    }

    /// The running `admin.mfa.session_minutes`.
    pub fn mfa_session_minutes(&self) -> u32 {
        self.0.load().mfa_session_minutes
    }

    /// The running `admin.mfa.single_session` (set with the rest of
    /// `admin.mfa` by [`AdminState::with_access_config`] and by
    /// [`AdminAccessHandle::prepare_config`] + [`AdminAccessHandle::install`]).
    pub fn mfa_single_session(&self) -> bool {
        self.0.load().mfa_single_session
    }

    /// Accepted tokens whose `totp_secret_file` cannot be used (they are
    /// refused until it is fixed), one line each.
    pub fn mfa_problems(&self) -> Vec<String> {
        self.0
            .load()
            .tokens()
            .filter_map(|t| t.totp_problem().map(str::to_string))
            .collect()
    }

    /// Ids of the accepted tokens.
    pub fn token_ids(&self) -> Vec<String> {
        self.0.load().tokens().map(|t| t.id.clone()).collect()
    }

    /// The accepted tokens (hashed), with their roles, expiry and networks.
    pub fn tokens(&self) -> Vec<AdminToken> {
        self.0.load().tokens().cloned().collect()
    }

    /// The running `admin.allowed_ips`.
    pub fn allowed_ips(&self) -> Vec<IpNet> {
        self.0.load().allowed_ips.clone()
    }

    fn update(&self, f: impl FnOnce(&mut AdminAccess)) {
        let mut a = AdminAccess::clone(&self.0.load());
        f(&mut a);
        self.0.store(Arc::new(a.rebuilt()));
    }
}

/// Shared state of the admin API.
#[derive(Clone)]
pub struct AdminState {
    pub history: Arc<HistorySink>,
    pub blocks: Option<Arc<AutoBlock>>,
    /// The kill switch (`/admin/halts`; 503 when `None`).
    pub halts: Option<Arc<shield_block::halt::HaltBoard>>,
    pub notifier: Option<Notifier>,
    /// Accepted tokens, `Host` names and networks (see [`AdminAccessHandle`]).
    access: AdminAccessHandle,
    /// `POST /admin/reload` (503 when `None`).
    pub reloader: Option<Arc<dyn Reloader>>,
    /// Receives one [`AdminAuditRecord`] per request (SIEM forwarding).
    audit_sink: Option<Arc<dyn AdminAuditSink>>,
    /// State of other components for `/admin/status` and `/admin/metrics`
    /// (see [`AdminState::with_status_source`]).
    status_sources: Vec<(&'static str, StatusSource)>,
    auth_failures: Arc<AuthThrottle>,
    /// Accepted one-time codes and second-factor sessions (kept by
    /// reloads).
    mfa: Arc<Mutex<MfaTable>>,
    /// The most recent authenticated request of every administrator id
    /// (memory only; `previous_access` of `GET /admin/whoami`).
    last_access: Arc<Mutex<LastAccessTable>>,
    metrics_cache: Arc<tokio::sync::Mutex<Option<(Instant, Value)>>>,
    /// The web console (`admin.console`), see [`AdminState::with_console`].
    console: Option<console::ConsoleSettings>,
    /// The server's idle clocks of console sessions ([`idle`]).
    console_idle: Arc<Mutex<idle::IdleTable>>,
    /// The configuration file for token management ([`manage`]; 503 when
    /// `None`).
    config_file: Option<Arc<dyn manage::ConfigFile>>,
    /// Changes of the configuration file run one at a time.
    config_lock: Arc<tokio::sync::Mutex<()>>,
    /// `admin.manage.enabled`: token and configuration changes are
    /// allowed (see [`manage`], "Guards"). Off: they are refused.
    manage_enabled: bool,
}

/// Key of the status source that lists the optional components that are
/// not running or run degraded, as `[{"component", "reason"}]` (set by
/// the binary: media inspection without its models, a syslog target that
/// could not be set up, the egress listener, ...).
pub const COMPONENTS_KEY: &str = "components";

/// Reads the current state of a component the admin API does not know
/// itself (for example the syslog forwarder), as JSON. Called on every
/// `/admin/status` and `/admin/metrics` request: it must be cheap and must
/// not block.
pub type StatusSource = Arc<dyn Fn() -> Value + Send + Sync>;

impl AdminState {
    pub fn new(history: Arc<HistorySink>) -> Self {
        Self {
            history,
            blocks: None,
            halts: None,
            notifier: None,
            access: AdminAccessHandle(Arc::new(ArcSwap::from_pointee(AdminAccess::new(
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )))),
            reloader: None,
            audit_sink: None,
            status_sources: Vec::new(),
            auth_failures: Arc::new(AuthThrottle::new()),
            mfa: Arc::new(Mutex::new(MfaTable::default())),
            last_access: Arc::new(Mutex::new(LastAccessTable::default())),
            metrics_cache: Arc::new(tokio::sync::Mutex::new(None)),
            console: None,
            console_idle: Arc::new(Mutex::new(idle::IdleTable::default())),
            config_file: None,
            config_lock: Arc::new(tokio::sync::Mutex::new(())),
            manage_enabled: false,
        }
    }

    /// Serves the web console (`admin.console.enabled`, see [`console`])
    /// under `/console/` and lets the console's own browser requests pass
    /// the browser protection (the narrow exception of
    /// [`console::browser_request_allowed`]; the crate docs say exactly
    /// what changes). Set it before [`router`] is built, and only on a
    /// listener [`console::serve_check`] accepts. Without it there is no
    /// console route and every request with a browser signal is refused.
    pub fn with_console(mut self, settings: console::ConsoleSettings) -> Self {
        self.console = Some(settings);
        self
    }

    /// The console settings when the console is served.
    pub fn console(&self) -> Option<&console::ConsoleSettings> {
        self.console.as_ref()
    }

    /// The handle a configuration reload uses to swap the tokens, `Host`
    /// names and networks (shared with every clone of this state and with
    /// the router built from it).
    pub fn access(&self) -> AdminAccessHandle {
        self.access.clone()
    }

    /// The accepted tokens (hashed).
    pub fn tokens(&self) -> Vec<AdminToken> {
        self.access.tokens()
    }

    /// The extra accepted `Host` names.
    pub fn allowed_hosts(&self) -> Vec<String> {
        self.access.0.load().allowed_hosts.clone()
    }

    /// Adds accepted `Host` names (exact or `*.suffix`).
    pub fn with_allowed_hosts<I, S>(self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.access
            .update(|a| a.allowed_hosts.extend(hosts.into_iter().map(Into::into)));
        self
    }

    /// Adds networks to `admin.allowed_ips` (empty = any address).
    pub fn with_allowed_ips(self, nets: impl IntoIterator<Item = IpNet>) -> Self {
        self.access.update(|a| a.allowed_ips.extend(nets));
        self
    }

    /// The access part of the `admin` section in one step: the configured
    /// tokens with all their fields (replaced by reloads), the extra `Host`
    /// names, `admin.allowed_ips` and `admin.mfa` (`session_minutes`,
    /// `single_session`). Same
    /// checks as [`AdminAccessHandle::prepare_config`] (ids must also
    /// differ from the tokens already added), except one: a token whose
    /// `totp_secret_file` cannot be used does not fail this (start-up: the
    /// admin API runs with the other tokens); it is installed refused and
    /// the problem is logged. [`AdminState::with_access_config_report`]
    /// also returns these problems.
    pub fn with_access_config(self, admin: &AdminConfig) -> Result<Self, String> {
        self.with_access_config_report(admin).map(|(s, _)| s)
    }

    /// [`AdminState::with_access_config`], also returning the tokens whose
    /// `totp_secret_file` cannot be used (one line each, see
    /// [`PreparedAccess::mfa_problems`]; logged as errors here) so the
    /// caller can report a degraded admin API.
    pub fn with_access_config_report(
        self,
        admin: &AdminConfig,
    ) -> Result<(Self, Vec<String>), String> {
        let p = self.access.prepare_config_lenient(admin)?;
        let current = self.access.0.load_full();
        check_configured(&p.configured, &current.tokens().collect::<Vec<_>>())?;
        for problem in &p.problems {
            tracing::error!(
                problem = %problem,
                "admin API: a token's second factor cannot be used; the token is refused until \
                 its totp_secret_file is fixed (then `shield reload`)"
            );
        }
        let problems = p.problems;
        self.access.update(|a| {
            a.configured.extend(p.configured);
            a.allowed_hosts.extend(p.allowed_hosts);
            a.allowed_ips.extend(p.allowed_ips.unwrap_or_default());
            if let Some(m) = p.mfa_session_minutes {
                a.mfa_session_minutes = m;
            }
            if let Some(single) = p.mfa_single_session {
                a.mfa_single_session = single;
            }
        });
        Ok((self, problems))
    }

    /// Single sign-on: bearer tokens that match no admin token are given
    /// to `sso` (see [`AdminSso`] and the crate docs). Kept by reloads of
    /// the token set; [`AdminAccessHandle::set_sso`] replaces it.
    pub fn with_sso(self, sso: Arc<dyn AdminSso>) -> Self {
        self.access.set_sso(Some(sso));
        self
    }

    pub fn with_halts(mut self, halts: Arc<shield_block::halt::HaltBoard>) -> Self {
        self.halts = Some(halts);
        self
    }

    pub fn with_blocks(mut self, blocks: Arc<AutoBlock>) -> Self {
        self.blocks = Some(blocks);
        self
    }

    pub fn with_notifier(mut self, notifier: Notifier) -> Self {
        self.notifier = Some(notifier);
        self
    }

    /// Enables `POST /admin/reload` (and the reload metrics).
    pub fn with_reloader(mut self, reloader: Arc<dyn Reloader>) -> Self {
        self.reloader = Some(reloader);
        self
    }

    /// Token management and configuration editing through the
    /// configuration file `file` ([`manage`]); needs the reloader too
    /// ([`AdminState::with_reloader`]). Without
    /// [`AdminState::with_manage`] the lists and settings can be read and
    /// every change is refused.
    pub fn with_config_file(mut self, file: Arc<dyn manage::ConfigFile>) -> Self {
        self.config_file = Some(file);
        self
    }

    /// `admin.manage.enabled`: allows token and configuration changes
    /// (each still needs a request that passed a second factor).
    pub fn with_manage(mut self, enabled: bool) -> Self {
        self.manage_enabled = enabled;
        self
    }

    /// Sends one [`AdminAuditRecord`] per admin request to `sink`, after
    /// the response status is known (also for refused requests; the
    /// unauthenticated and pre-authentication rejections are rate limited
    /// like their `admin_access_log` rows). Called inline: the sink must
    /// only enqueue. Set it before [`router`] is built.
    pub fn with_audit_sink(mut self, sink: Arc<dyn AdminAuditSink>) -> Self {
        self.audit_sink = Some(sink);
        self
    }

    /// Adds the state of another component to `GET /admin/status` and
    /// `GET /admin/metrics` under `key` (for example `siem`: one object
    /// per syslog target). The Prometheus text format exports the keys it
    /// knows (see [`prometheus`]). A key the documents already use is
    /// ignored.
    pub fn with_status_source(mut self, key: &'static str, source: StatusSource) -> Self {
        self.status_sources.push((key, source));
        self
    }

    /// `doc` with every status source added (existing keys win).
    fn with_sources(&self, mut doc: Value) -> Value {
        if let Some(map) = doc.as_object_mut() {
            for (key, source) in &self.status_sources {
                if !map.contains_key(*key) {
                    map.insert((*key).to_string(), source());
                }
            }
        }
        doc
    }

    /// The source [`COMPONENTS_KEY`] lists optional components that are
    /// not running or run degraded (a non-empty array): `/admin/status`
    /// is then not `ok` and the `shield_degraded` metric is 1.
    fn components_degraded(doc: &Value) -> bool {
        doc.get(COMPONENTS_KEY)
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
    }

    /// Adds a plaintext token (stored hashed; role `admin`, no expiry, no
    /// network limit). Empty tokens are ignored. Kept by configuration
    /// reloads (e.g. `SHIELD_ADMIN_TOKEN`, id [`ENV_TOKEN_ID`]).
    pub fn with_token(self, admin_id: impl Into<String>, token: impl Into<String>) -> Self {
        let token = token.into();
        if !token.is_empty() {
            let t = AdminToken::from_plain(admin_id, &token);
            self.access.update(|a| a.fixed.push(t));
        }
        self
    }

    /// Adds one token built in code (any role, expiry, networks). Kept by
    /// configuration reloads.
    pub fn with_admin_token(self, token: AdminToken) -> Self {
        self.access.update(|a| a.fixed.push(token));
        self
    }

    /// Adds one pre-hashed token (`sha256` = hex SHA-256 of the token).
    /// Kept by configuration reloads.
    pub fn with_token_sha256(
        self,
        admin_id: impl Into<String>,
        sha256_hex: &str,
    ) -> Result<Self, String> {
        let t = AdminToken::from_sha256_hex(admin_id, sha256_hex)?;
        self.access.update(|a| a.fixed.push(t));
        Ok(self)
    }

    /// Adds pre-hashed tokens as `(id, sha256_hex)` pairs (role `admin`,
    /// no expiry, no network limit). Ids must be unique and not `env`.
    /// A configuration reload replaces them ([`AdminAccessHandle`]).
    pub fn with_hashed_tokens<I, A, B>(self, tokens: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = (A, B)>,
        A: Into<String>,
        B: AsRef<str>,
    {
        let current = self.access.0.load_full();
        let added = tokens
            .into_iter()
            .map(|(id, h)| AdminToken::from_sha256_hex(id, h.as_ref()))
            .collect::<Result<Vec<_>, _>>()?;
        check_configured(&added, &current.tokens().collect::<Vec<_>>())?;
        self.access.update(|a| a.configured.extend(added));
        Ok(self)
    }

    /// Checks the second factor of an authenticated token (crate docs,
    /// step 5): `Ok(session end)` when it passes (`None`: no session, e.g.
    /// a token without a second factor), the refusal otherwise. Records an
    /// accepted code (replay) and opens or renews the session of the token
    /// from `peer`; with `single_session` it also ends the token's sessions
    /// from every other address (`admin.mfa.single_session`).
    fn second_factor(
        &self,
        token: &AdminToken,
        otp: Otp,
        peer: Option<IpAddr>,
        now: UtcDateTime,
        session_minutes: u32,
        single_session: bool,
    ) -> Result<Option<UtcDateTime>, Denied> {
        let secret = match &token.factor {
            Factor::None | Factor::External => return Ok(None),
            Factor::Unusable(_) => return Err(Denied::OtpUnavailable),
            Factor::Totp(s) => s,
        };
        let len = SignedDuration::minutes(i64::from(session_minutes));
        let binding = session_binding(token, secret);
        match otp {
            Otp::Missing => {
                let mut table = self.mfa_table();
                peer.and_then(|p| table.session(&token.id, p, &binding, now, len, single_session))
                    .map(Some)
                    .ok_or(Denied::OtpRequired)
            }
            Otp::Malformed => Err(Denied::OtpInvalid("malformed")),
            Otp::Code(code) => {
                let unix = u64::try_from(datetime::unix_millis(now).div_euclid(1000)).unwrap_or(0);
                // The lock check, the comparison and the count happen under
                // one lock: concurrent guesses cannot pass the limit.
                let mut table = self.mfa_table();
                if let Some(wait) = table.code_lock(&token.id, now) {
                    return Err(Denied::OtpLocked(wait));
                }
                let Some(step) = secret.verify(&code, unix) else {
                    table.code_failed(&token.id, now);
                    return Err(Denied::OtpInvalid("wrong"));
                };
                if !table.accept(&token.id, step, totp::step_of(unix)) {
                    table.code_failed(&token.id, now);
                    return Err(Denied::OtpInvalid("replayed"));
                }
                table.code_failures.remove(&token.id);
                if single_session {
                    let ended = table.end_others(&token.id, peer);
                    if !ended.is_empty() {
                        tracing::warn!(
                            target: "shield::audit",
                            admin_id = %token.id,
                            peer = ?peer,
                            ended = ended.len(),
                            ended_from = ?&ended[..ended.len().min(16)],
                            "admin API: a one-time code was accepted; the token's second-factor \
                             sessions from other addresses were ended (admin.mfa.single_session)"
                        );
                    }
                }
                Ok(peer.map(|p| {
                    table.open(&token.id, p, binding, now, len);
                    datetime::saturating_add(now, len)
                }))
            }
        }
    }

    /// The idle limit of console sessions: `Some` while the console is
    /// served with `idle_minutes` above 0 ([`idle`]).
    fn console_idle_limit(&self) -> Option<SignedDuration> {
        let minutes = self.console.as_ref()?.idle_minutes();
        (minutes > 0).then(|| SignedDuration::minutes(i64::from(minutes)))
    }

    fn idle_table(&self) -> std::sync::MutexGuard<'_, idle::IdleTable> {
        self.console_idle.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The idle check of a console request ([`idle`]): `Ok(Some(key))` for
    /// a live console session (its clock moves once the request passes
    /// every other check), `Ok(None)` when there is no clock (not a console
    /// request, or no idle limit), the refusal otherwise. A session that
    /// runs out at this request also ends the token's second-factor session
    /// from `peer`.
    fn console_idle(
        &self,
        token: &AdminToken,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
        now: UtcDateTime,
    ) -> Result<Option<[u8; 32]>, Denied> {
        let Some(limit) = self.console_idle_limit() else {
            return Ok(None);
        };
        if !headers.contains_key(console::CONSOLE_HEADER) {
            return Ok(None);
        }
        let Some(session) = idle::session_id(headers) else {
            return Err(Denied::ConsoleSession);
        };
        let key = idle::key(&token.id, &token.sha256, session);
        let check = self.idle_table().check(key, now, limit);
        match check {
            idle::IdleCheck::Live => Ok(Some(key)),
            idle::IdleCheck::Ended => Err(Denied::ConsoleIdle),
            idle::IdleCheck::Expired => {
                // Only when the session runs out, not on every later
                // request of it: a new sign-in of the same token from the
                // same address may have opened a new second-factor session.
                let ended = peer.is_some_and(|p| self.mfa_table().end(&token.id, p));
                tracing::warn!(
                    target: "shield::audit",
                    admin_id = %token.id,
                    peer = ?peer,
                    idle_minutes = limit.whole_minutes(),
                    mfa_session_ended = ended,
                    "admin API: a console session was idle longer than admin.console.idle_minutes; \
                     its requests are refused from now on"
                );
                Err(Denied::ConsoleIdle)
            }
        }
    }

    fn mfa_table(&self) -> std::sync::MutexGuard<'_, MfaTable> {
        self.mfa.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Records an authenticated request of `id` at `now` from `peer`;
    /// returns the one before it (memory only, never fails).
    fn record_access(&self, id: &str, now: UtcDateTime, peer: Option<IpAddr>) -> Option<Access> {
        self.last_access
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record(id, Access { ts: now, peer })
    }

    /// Hands `record` to the audit sink, if one is set (inline, never
    /// awaited).
    fn emit(&self, record: impl FnOnce() -> AdminAuditRecord) {
        if let Some(sink) = &self.audit_sink {
            sink.record(&record());
        }
    }
}

/// The bearer token of an `Authorization` value (`None`: none or empty).
fn bearer_of(header: Option<&str>) -> Option<&str> {
    let presented = header?.strip_prefix("Bearer ")?.trim();
    (!presented.is_empty()).then_some(presented)
}

/// Hashes the presented token and compares it in constant time against
/// every accepted hash of `access` (no early exit, no length leak).
/// Expiry is not checked here.
fn authenticate(access: &AdminAccess, bearer: Option<&str>) -> Option<AdminToken> {
    let digest: [u8; 32] = Sha256::digest(bearer?.as_bytes()).into();
    let mut found = None;
    for t in access.tokens() {
        if bool::from(t.sha256.ct_eq(&digest)) {
            found = Some(t);
        }
    }
    found.cloned()
}

/// Asks the single sign-on authenticator about a bearer token that is no
/// admin token. Refusals are logged (the reason, never the token).
async fn authenticate_sso(
    sso: &Arc<dyn AdminSso>,
    bearer: &str,
    peer: Option<IpAddr>,
) -> Option<AdminToken> {
    match sso.authenticate(bearer).await? {
        Err(reason) => {
            tracing::warn!(
                peer = ?peer,
                reason = %printable(&reason),
                "admin API: single sign-on token refused; request refused as unauthorized"
            );
            None
        }
        Ok(a) if !sso::valid_id(&a.id) => {
            tracing::error!(
                peer = ?peer,
                "admin API: the single sign-on authenticator returned an administrator id that \
                 is not `sso:<printable value>`; request refused as unauthorized"
            );
            None
        }
        Ok(a) => Some(AdminToken::sso(a)),
    }
}

/// Header that carries the one-time code of a token with a second factor.
pub const OTP_HEADER: &str = "x-shield-otp";

/// The one-time code a request carries.
enum Otp {
    /// No `X-Shield-OTP` (or an empty one).
    Missing,
    /// Not 6 ASCII digits, not text, or more than one header.
    Malformed,
    /// 6 ASCII digits.
    Code(String),
}

fn otp_of(headers: &HeaderMap) -> Otp {
    let mut values = headers.get_all(OTP_HEADER).iter();
    let Some(v) = values.next() else {
        return Otp::Missing;
    };
    if values.next().is_some() {
        return Otp::Malformed;
    }
    match v.to_str().map(str::trim) {
        Ok("") => Otp::Missing,
        Ok(code) if totp::parse_code(code).is_some() => Otp::Code(code.to_string()),
        _ => Otp::Malformed,
    }
}

/// What a second-factor session is bound to besides the token id and the
/// address: the token's hash and the secret. A new token or a new secret
/// (reload) ends the sessions of the old one.
fn session_binding(token: &AdminToken, secret: &totp::TotpSecret) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"shield-admin-mfa-session\0");
    h.update(token.sha256);
    h.update(secret.fingerprint());
    h.finalize().into()
}

/// Second-factor sessions held at once; when full, expired ones are
/// dropped first, then the oldest.
const MFA_MAX_SESSIONS: usize = 1024;
/// Size of the replay table above which steps that can no longer be
/// replayed (older than the window) are dropped.
const MFA_REPLAY_PRUNE_AT: usize = 1024;
/// Wrong (or already used) one-time codes of one token, from any address,
/// within [`AUTH_WINDOW`] before the token's codes are locked out for
/// [`AUTH_LOCKOUT`] (doubling for repeats up to [`AUTH_MAX_LOCKOUT`]).
/// The per-address lockout alone would let guesses spread over many
/// addresses through: a six-digit code needs a limit of its own.
const OTP_TOKEN_MAX_FAILURES: u32 = AUTH_MAX_FAILURES;
/// Size of the per-token failure table above which entries whose window
/// and lock are over are dropped (it only holds ids of tokens with a
/// second factor, which come from the configuration).
const OTP_TOKEN_PRUNE_AT: usize = 1024;

/// Accepted one-time codes (replay protection) and the sessions they
/// opened.
#[derive(Default)]
struct MfaTable {
    /// Last accepted step per token id: a code of that step or an earlier
    /// one is refused.
    last_step: HashMap<String, u64>,
    /// (token id, canonical client address) -> session.
    sessions: HashMap<(String, IpAddr), MfaSession>,
    /// Wrong codes per token id, from every address together.
    code_failures: HashMap<String, CodeFailures>,
}

/// Wrong one-time codes of one token (see [`OTP_TOKEN_MAX_FAILURES`]).
struct CodeFailures {
    window_start: UtcDateTime,
    failures: u32,
    locked_until: Option<UtcDateTime>,
    lockouts: u32,
}

impl CodeFailures {
    /// Neither the failure window nor the lock is running at `now`.
    fn over(&self, now: UtcDateTime) -> bool {
        let window_end = datetime::saturating_add(self.window_start, std_duration(AUTH_WINDOW));
        now >= window_end && self.locked_until.is_none_or(|u| now >= u)
    }
}

/// `d` as a [`SignedDuration`] (the constants used here always fit).
fn std_duration(d: Duration) -> SignedDuration {
    datetime::duration_from_std(d).unwrap_or(datetime::MAX_DURATION)
}

struct MfaSession {
    accepted_at: UtcDateTime,
    binding: [u8; 32],
}

impl MfaTable {
    /// End of the live session of token `id` from `peer`, if any (`len`:
    /// the current `admin.mfa.session_minutes`). A session from before a
    /// clock jump back, of another token or secret, or past its end is
    /// dropped. With `single` (`admin.mfa.single_session`) so is a session
    /// that is not the token's most recent live one (two places held
    /// sessions when the setting was turned on: the newer one stays).
    fn session(
        &mut self,
        id: &str,
        peer: IpAddr,
        binding: &[u8; 32],
        now: UtcDateTime,
        len: SignedDuration,
        single: bool,
    ) -> Option<UtcDateTime> {
        let key = (id.to_string(), peer);
        let s = self.sessions.get(&key)?;
        let end = datetime::saturating_add(s.accepted_at, len);
        let live = |s: &MfaSession| {
            s.accepted_at <= now
                && now < datetime::saturating_add(s.accepted_at, len)
                && bool::from(s.binding.ct_eq(binding))
        };
        let superseded = single && {
            let mine = (s.accepted_at, peer);
            self.sessions
                .iter()
                .any(|((i, p), o)| i == id && *p != peer && live(o) && (o.accepted_at, *p) > mine)
        };
        if live(s) && !superseded {
            Some(end)
        } else {
            self.sessions.remove(&key);
            None
        }
    }

    /// Ends the session of token `id` from `peer` (`POST
    /// /admin/session/end`); true when there was one.
    fn end(&mut self, id: &str, peer: IpAddr) -> bool {
        self.sessions.remove(&(id.to_string(), peer)).is_some()
    }

    /// Ends the sessions of token `id` from every address but `keep`
    /// (`None`: from every address); the addresses whose session ended.
    fn end_others(&mut self, id: &str, keep: Option<IpAddr>) -> Vec<IpAddr> {
        let mut ended = Vec::new();
        self.sessions.retain(|(i, p), _| {
            let other = i == id && Some(*p) != keep;
            if other {
                ended.push(*p);
            }
            !other
        });
        ended.sort();
        ended
    }

    /// The remaining lock of token `id`'s one-time codes at `now`, if any.
    fn code_lock(&self, id: &str, now: UtcDateTime) -> Option<SignedDuration> {
        let until = self.code_failures.get(id)?.locked_until?;
        (now < until).then(|| until - now)
    }

    /// Counts a wrong (or already used) code of token `id` at `now`; locks
    /// the token's codes out at [`OTP_TOKEN_MAX_FAILURES`] within the
    /// window. Returns the lock when this failure started one.
    fn code_failed(&mut self, id: &str, now: UtcDateTime) -> Option<SignedDuration> {
        if !self.code_failures.contains_key(id) && self.code_failures.len() >= OTP_TOKEN_PRUNE_AT {
            self.code_failures.retain(|_, f| !f.over(now));
        }
        let f = self
            .code_failures
            .entry(id.to_string())
            .or_insert(CodeFailures {
                window_start: now,
                failures: 0,
                locked_until: None,
                lockouts: 0,
            });
        let window_end = datetime::saturating_add(f.window_start, std_duration(AUTH_WINDOW));
        if now >= window_end || now < f.window_start {
            f.window_start = now;
            f.failures = 0;
        }
        f.failures = f.failures.saturating_add(1);
        if f.failures < OTP_TOKEN_MAX_FAILURES {
            return None;
        }
        let lock = (AUTH_LOCKOUT * 2u32.saturating_pow(f.lockouts.min(4))).min(AUTH_MAX_LOCKOUT);
        let lock = std_duration(lock);
        f.lockouts = f.lockouts.saturating_add(1);
        f.failures = 0;
        f.window_start = now;
        f.locked_until = Some(datetime::saturating_add(now, lock));
        tracing::warn!(
            target: "shield::audit",
            admin_id = %id,
            lockout_s = lock.whole_seconds(),
            "admin API: too many wrong one-time codes for this token (from any address); its \
             codes are refused until the lock ends (open sessions are kept)"
        );
        Some(lock)
    }

    /// Records an accepted code of `step` for token `id`; `false` (and
    /// nothing recorded) when that step or a later one was accepted
    /// before: a replay.
    fn accept(&mut self, id: &str, step: u64, current: u64) -> bool {
        if self.last_step.get(id).is_some_and(|&last| step <= last) {
            return false;
        }
        if self.last_step.len() >= MFA_REPLAY_PRUNE_AT {
            // Codes of steps before `current - WINDOW` are refused anyway.
            self.last_step
                .retain(|_, last| last.saturating_add(totp::WINDOW) >= current);
        }
        self.last_step.insert(id.to_string(), step);
        true
    }

    /// Opens (or renews) the session of token `id` from `peer` at `now`.
    fn open(
        &mut self,
        id: &str,
        peer: IpAddr,
        binding: [u8; 32],
        now: UtcDateTime,
        len: SignedDuration,
    ) {
        let key = (id.to_string(), peer);
        if !self.sessions.contains_key(&key) && self.sessions.len() >= MFA_MAX_SESSIONS {
            self.sessions.retain(|_, s| {
                s.accepted_at <= now && now < datetime::saturating_add(s.accepted_at, len)
            });
            if self.sessions.len() >= MFA_MAX_SESSIONS {
                let oldest = self
                    .sessions
                    .iter()
                    .min_by_key(|(_, s)| s.accepted_at)
                    .map(|(k, _)| k.clone());
                if let Some(k) = oldest {
                    self.sessions.remove(&k);
                }
            }
        }
        self.sessions.insert(
            key,
            MfaSession {
                accepted_at: now,
                binding,
            },
        );
    }
}

/// Administrator ids whose most recent authenticated request is kept;
/// when full, the id used longest ago is dropped.
const LAST_ACCESS_MAX_IDS: usize = 4096;

/// When and from where an administrator id last made an authenticated
/// request (`previous_access` of `GET /admin/whoami`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Access {
    ts: UtcDateTime,
    /// Canonical client address; `None` without `ConnectInfo`.
    peer: Option<IpAddr>,
}

/// The most recent authenticated request per administrator id (token id
/// or `sso:<id>`), in memory only: empty after a restart, bounded to
/// [`LAST_ACCESS_MAX_IDS`] ids.
#[derive(Default)]
struct LastAccessTable {
    /// id -> (last access, order of the update).
    entries: HashMap<String, (Access, u64)>,
    counter: u64,
}

impl LastAccessTable {
    /// Records an authenticated request of `id`; returns the one before
    /// it (`None`: none since the start, or the id was dropped).
    fn record(&mut self, id: &str, now: Access) -> Option<Access> {
        self.counter += 1;
        let order = self.counter;
        if let Some(e) = self.entries.get_mut(id) {
            return Some(std::mem::replace(e, (now, order)).0);
        }
        if self.entries.len() >= LAST_ACCESS_MAX_IDS {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, (_, o))| *o)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                self.entries.remove(&k);
            }
        }
        self.entries.insert(id.to_string(), (now, order));
        None
    }
}

/// What the auth layer knows about an accepted request besides
/// [`AdminPrincipal`] (request extension, crate-private).
#[derive(Debug, Clone, Copy)]
struct RequestContext {
    /// Canonical client address (`ConnectInfo`).
    peer: Option<IpAddr>,
    /// The administrator's authenticated request before this one.
    previous: Option<Access>,
}

/// Authenticated admin id, put into request extensions by the auth layer.
#[derive(Debug, Clone)]
pub struct AdminId(pub String);

/// The authenticated token's id, role and expiry, put into request
/// extensions by the auth layer (next to [`AdminId`]).
#[derive(Debug, Clone)]
pub struct AdminPrincipal {
    pub id: String,
    pub role: AdminRole,
    pub expires_at: Option<UtcDateTime>,
    /// The token has a second factor ([`AdminToken::has_mfa`]).
    pub mfa: bool,
    /// End of the second-factor session this request was accepted in (or
    /// opened), if any.
    pub mfa_session_expires_at: Option<UtcDateTime>,
}

/// API error -> JSON `{"error": "..."}`. Internal details are logged, not returned.
#[derive(Debug)]
pub enum ApiError {
    BadRequest(String),
    NotFound,
    Unavailable(&'static str),
    /// 429, optionally with `Retry-After` seconds.
    TooMany(String, Option<u64>),
    Internal,
}

impl From<HistoryError> for ApiError {
    fn from(e: HistoryError) -> Self {
        match e {
            HistoryError::BadRequest(m) => ApiError::BadRequest(m),
            other => {
                tracing::error!(error = %other, "admin api error");
                ApiError::Internal
            }
        }
    }
}

impl From<VerifyError> for ApiError {
    fn from(e: VerifyError) -> Self {
        match e {
            VerifyError::Busy => ApiError::TooMany(e.to_string(), Some(60)),
            VerifyError::RateLimited { retry_after_s } => {
                ApiError::TooMany(e.to_string(), Some(retry_after_s))
            }
            VerifyError::Failed(h) => h.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (code, msg, retry) = match self {
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, m, None),
            ApiError::NotFound => (StatusCode::NOT_FOUND, "not found".into(), None),
            ApiError::Unavailable(m) => (StatusCode::SERVICE_UNAVAILABLE, m.into(), None),
            ApiError::TooMany(m, r) => (StatusCode::TOO_MANY_REQUESTS, m, r),
            ApiError::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error".into(),
                None,
            ),
        };
        let mut resp = (code, Json(json!({ "error": msg }))).into_response();
        if let Some(r) = retry {
            if let Ok(v) = HeaderValue::from_str(&r.max(1).to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, v);
            }
        }
        resp
    }
}

type ApiResult = Result<Json<Value>, ApiError>;

fn to_value<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

/// Every route of the admin API (registered through [`rbac::Routes`], so
/// the permission table can be checked against it).
pub(crate) fn routes() -> rbac::Routes {
    use axum::http::Method as M;
    rbac::Routes::new()
        .add(M::GET, "/admin/whoami", whoami)
        .add(M::POST, "/admin/session/end", end_session)
        .add(M::GET, "/admin/events", list_events)
        .add(M::GET, "/admin/events/{id}", get_event)
        .add(M::GET, "/admin/events/{id}/raw", get_event_raw)
        .add(M::GET, "/admin/requests", list_requests)
        .add(M::GET, "/admin/stats", stats)
        .add(M::GET, "/admin/stats/top-attackers", top_attackers)
        .add(M::GET, "/admin/blocks", list_blocks)
        .add(M::POST, "/admin/blocks", create_block)
        .add(M::DELETE, "/admin/blocks/{target}", revoke_block)
        .add(M::GET, "/admin/blocks/history", block_history)
        .add(M::POST, "/admin/blocks/{target}/release", release_block)
        .add(M::POST, "/admin/blocks/{target}/forgive", forgive_block)
        .add(M::GET, "/admin/halts", halts::list)
        .add(M::POST, "/admin/halts", halts::create)
        .add(M::DELETE, "/admin/halts/{target}", halts::release)
        .add(M::POST, "/admin/halts/{target}/release", halts::release)
        .add(M::GET, "/admin/deliveries", list_deliveries)
        .add(M::POST, "/admin/deliveries/{id}/retry", retry_delivery)
        .add(M::GET, "/admin/audit/verify", verify_chain)
        .add(M::POST, "/admin/audit/verify", verify_chain_against)
        .add(M::POST, "/admin/audit/checkpoint", create_checkpoint)
        .add(M::GET, "/admin/audit/access-log", access_log)
        .add(M::GET, "/admin/export/{dataset}", export_report)
        .add(M::GET, "/admin/tokens", manage::list)
        .add(M::POST, "/admin/tokens", manage::create)
        .add(M::POST, "/admin/tokens/{kind}/{id}", manage::update)
        .add(M::POST, "/admin/tokens/{kind}/{id}/revoke", manage::revoke)
        .add(M::GET, "/admin/config", manage::config_get)
        .add(M::POST, "/admin/config", manage::config_set)
        .add(M::GET, "/admin/notify/targets", list_targets)
        .add(M::POST, "/admin/notify/targets", create_target)
        .add(M::PATCH, "/admin/notify/targets/{id}", update_target)
        .add(M::DELETE, "/admin/notify/targets/{id}", delete_target)
        .add(M::POST, "/admin/notify/targets/{id}/test", test_target)
        .add(M::GET, "/admin/metrics", metrics)
        .add(M::GET, "/admin/status", status)
        .add(M::POST, "/admin/reload", reload)
}

/// Builds the admin router (all routes under `/admin`, and the console's
/// under `/console` when [`AdminState::with_console`] was called). Add API
/// routes in `routes()` only, each with an entry in [`rbac::PERMISSIONS`].
pub fn router(state: AdminState) -> Router {
    let guard = Arc::new(BrowserGuard::new(&state));
    let api = routes().into_router().layer(middleware::from_fn_with_state(
        state.clone(),
        auth_and_audit,
    ));
    // The console's files are added after the token layer (they need no
    // token and are not audited: they hold no data) and before the browser
    // guard (the `Host` names and `admin.allowed_ips` apply to them).
    console::mount(api, state.console.clone())
        // Outermost: runs before the token check.
        .layer(middleware::from_fn_with_state(guard, browser_guard))
        .with_state(state)
        // Very outermost, also for unrouted paths and 401/403/404.
        .layer(middleware::from_fn(harden_headers))
}

/// D105: no caching of admin responses, no MIME sniffing, and a
/// `Content-Type` that a browser cannot render as HTML. The console's
/// files ([`console::is_console_response`]) keep their own `Content-Type`
/// (HTML, JavaScript, CSS) and security headers.
async fn harden_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let console = console::is_console_response(&resp);
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if console {
        return resp;
    }
    let safe = h
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            let v = v.trim().to_ascii_lowercase();
            // `text/csv`: report exports (`export`), sent as attachments.
            v.starts_with("application/json")
                || v.starts_with("text/plain")
                || v.starts_with("text/csv")
        })
        .unwrap_or(false);
    if !safe {
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
    }
    resp
}

// ------------------------------------------------------- browser guard

/// Minimum seconds between two audit rows for rejected requests.
const REJECT_LOG_INTERVAL_MS: u64 = 60_000;
const MAX_EVIDENCE: usize = 120;

/// Why a request was turned away before authentication.
enum Rejected {
    /// Carries this browser signal header.
    Browser(&'static str),
    /// `what` (`host` / `authority`) is not an accepted name.
    Host { what: &'static str, value: String },
    /// The TCP peer is not in `admin.allowed_ips` (`None`: unknown peer).
    Address(Option<IpAddr>),
}

impl Rejected {
    fn reason(&self) -> &'static str {
        match self {
            Rejected::Browser(_) => "browser_request",
            Rejected::Host { .. } => "host_not_allowed",
            Rejected::Address(_) => "ip_not_allowed",
        }
    }

    /// Short printable evidence (never a token: `Authorization` is not read).
    fn evidence(&self) -> String {
        match self {
            Rejected::Browser(signal) => format!("browser signal: {signal}"),
            Rejected::Host { what, value } => format!("{what}={value}"),
            Rejected::Address(peer) => match peer {
                Some(p) => format!("peer={p} not in admin.allowed_ips"),
                None => "peer unknown; admin.allowed_ips is set".into(),
            },
        }
    }
}

struct BrowserGuard {
    /// The accepted `Host` names and networks (swapped by reloads).
    access: AdminAccessHandle,
    history: Arc<HistorySink>,
    audit_sink: Option<Arc<dyn AdminAuditSink>>,
    start: Instant,
    /// Millis since `start` of the last audit row, `u64::MAX` before the first.
    last_logged: AtomicU64,
    suppressed: AtomicU64,
    /// The web console is served ([`AdminState::with_console`]): its own
    /// browser requests may pass (see [`BrowserGuard::check`]).
    console: bool,
}

impl BrowserGuard {
    fn new(state: &AdminState) -> Self {
        Self {
            access: state.access.clone(),
            history: state.history.clone(),
            audit_sink: state.audit_sink.clone(),
            start: Instant::now(),
            last_logged: AtomicU64::new(u64::MAX),
            suppressed: AtomicU64::new(0),
            console: state.console.is_some(),
        }
    }

    /// No browser signal, every `Host` / authority acceptable, and the
    /// peer in `admin.allowed_ips` (when set). Allocation-free for
    /// requests that pass with an IP-literal Host.
    ///
    /// With the console served, a request with a browser signal passes the
    /// first check only when [`console::browser_request_allowed`] says it
    /// is one of the console's own requests; the `Host` and address checks
    /// below apply to it unchanged. Without the console that function is
    /// never called.
    fn check(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
    ) -> Result<(), Rejected> {
        if let Some(signal) =
            browser_signal(headers.iter().map(|(n, v)| (n.as_str(), v.as_bytes())))
        {
            if !(self.console && console::browser_request_allowed(method, uri, headers)) {
                return Err(Rejected::Browser(signal));
            }
        }
        let access = self.access.0.load();
        let hosts = &access.hosts;
        if let Some(a) = uri.authority() {
            if !hosts.allows_raw(a.as_str()) {
                return Err(Rejected::host("authority", a.as_str().as_bytes()));
            }
        }
        for v in headers.get_all(header::HOST) {
            if !v.to_str().is_ok_and(|h| hosts.allows_raw(h)) {
                return Err(Rejected::host("host", v.as_bytes()));
            }
        }
        if !access.peer_allowed(peer) {
            return Err(Rejected::Address(peer));
        }
        Ok(())
    }

    /// `Some(n)` when an audit row may be written now (`n` rejections were
    /// suppressed since the last one). Unauthenticated callers must not be
    /// able to grow the hash chain without bound.
    fn admit_log(&self) -> Option<u64> {
        let now = self.start.elapsed().as_millis() as u64;
        loop {
            let last = self.last_logged.load(Ordering::Relaxed);
            if last != u64::MAX && now.saturating_sub(last) < REJECT_LOG_INTERVAL_MS {
                self.suppressed.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            if self
                .last_logged
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return Some(self.suppressed.swap(0, Ordering::Relaxed));
            }
        }
    }

    async fn record(&self, req: &RequestFacts, why: &Rejected) {
        let Some(suppressed) = self.admit_log() else {
            return;
        };
        if let Some(sink) = &self.audit_sink {
            sink.record(&req.record(
                self.history.store().now(),
                None,
                403,
                AdminAuditOutcome::Rejected,
            ));
        }
        let endpoint = &req.endpoint_printable();
        let evidence = why.evidence();
        tracing::warn!(
            reason = why.reason(),
            evidence = %evidence,
            suppressed,
            "admin request rejected before authentication (browser protection)"
        );
        let detail = format!(
            "rejected {}: {evidence}; suppressed={suppressed}",
            why.reason()
        );
        if let Err(e) = self
            .history
            .store()
            .log_admin_access_from(
                REJECTED_ADMIN_ID,
                endpoint,
                Some(&detail),
                Some(403),
                req.peer,
            )
            .await
        {
            tracing::error!(error = %e, "failed to write admin access log");
        }
    }
}

/// `admin_id` of access-log rows of requests rejected before the token check.
const REJECTED_ADMIN_ID: &str = "-";

impl Rejected {
    fn host(what: &'static str, value: &[u8]) -> Self {
        Rejected::Host {
            what,
            value: printable(&String::from_utf8_lossy(value)),
        }
    }
}

/// ASCII-graphic characters only, at most [`MAX_EVIDENCE`] of them.
fn printable(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .take(MAX_EVIDENCE)
        .collect()
}

/// The canonical TCP peer of a request (`ConnectInfo`), if the server
/// provides it.
fn peer_of(req: &Request) -> Option<IpAddr> {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_canonical())
}

/// What the audit trail records of a request (never a header value).
struct RequestFacts {
    peer: Option<IpAddr>,
    method: String,
    /// The path, ASCII only (see [`audit_text`]).
    path: String,
    /// Without the leading `?`; empty when there is none. ASCII only.
    query: String,
}

/// `s` with every byte outside printable ASCII percent-encoded (`%E2%80%AE`).
/// The URI parser lets UTF-8 through in a path, which the client chooses:
/// bidi overrides, zero-width or look-alike characters must not make an
/// audit row read as another endpoint wherever it is shown. Lossless, and
/// ASCII text (also its own `%` escapes) is kept as it is.
fn audit_text(s: &str) -> String {
    if s.bytes().all(|b| b.is_ascii_graphic()) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 16);
    for b in s.bytes() {
        if b.is_ascii_graphic() {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl RequestFacts {
    fn of(req: &Request) -> Self {
        Self {
            peer: peer_of(req),
            method: req.method().as_str().to_string(),
            path: audit_text(req.uri().path()),
            query: audit_text(req.uri().query().unwrap_or_default()),
        }
    }

    /// `admin_access_log.endpoint`: `METHOD /path`.
    fn endpoint(&self) -> String {
        format!("{} {}", self.method, self.path)
    }

    /// [`RequestFacts::endpoint`] shortened to printable characters (rows
    /// of requests refused before authentication).
    fn endpoint_printable(&self) -> String {
        format!("{} {}", self.method, printable(&self.path))
    }

    fn record(
        &self,
        ts: UtcDateTime,
        who: Option<&AdminToken>,
        status: u16,
        outcome: AdminAuditOutcome,
    ) -> AdminAuditRecord {
        AdminAuditRecord {
            ts,
            admin_id: who.map(|t| t.id.clone()),
            role: who.map(|t| t.role.as_str()),
            peer: self.peer.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            method: self.method.clone(),
            endpoint: self.path.clone(),
            query: self.query.clone(),
            status,
            outcome,
        }
    }
}

async fn browser_guard(State(g): State<Arc<BrowserGuard>>, req: Request, next: Next) -> Response {
    match g.check(req.method(), req.uri(), req.headers(), peer_of(&req)) {
        Ok(()) => next.run(req).await,
        Err(why) => {
            g.record(&RequestFacts::of(&req), &why).await;
            // No CORS headers, ever: a browser can neither preflight nor
            // read this.
            (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "forbidden", "reason": why.reason()})),
            )
                .into_response()
        }
    }
}

// ------------------------------------------------------- failed logins

/// Failed authentications per client before it is locked out.
const AUTH_MAX_FAILURES: u32 = 10;
/// Window the failures are counted in.
const AUTH_WINDOW: Duration = Duration::from_secs(60);
/// First lockout; doubles for repeat offenders up to [`AUTH_MAX_LOCKOUT`].
const AUTH_LOCKOUT: Duration = Duration::from_secs(60);
const AUTH_MAX_LOCKOUT: Duration = Duration::from_secs(900);
/// Clients tracked at once (what happens beyond it: see [`AuthThrottle`]).
const AUTH_MAX_CLIENTS: usize = 4096;
/// Clients remembered because they authenticated (least recently
/// authenticated forgotten first), and the failure entries kept for such
/// clients next to the [`AUTH_MAX_CLIENTS`].
const AUTH_MAX_KNOWN: usize = 1024;
/// How long a client is remembered after it last authenticated.
const AUTH_KNOWN_FOR: Duration = Duration::from_secs(7 * 24 * 3600);
/// The clients of [`is_host_client`].
const AUTH_HOST_CLIENTS: usize = 3;
/// IPv6 clients are tracked per /64, like the admin listener's per-IP
/// connection cap: a host normally owns a whole /64 and can use any
/// source address in it.
const AUTH_V6_PREFIX: u32 = 64;
/// At most one "table full" warning per this interval.
const AUTH_FULL_LOG_EVERY: Duration = Duration::from_secs(60);

/// The client a peer address counts as: IPv4 (and IPv4-mapped IPv6) by
/// address, except that all of 127.0.0.0/8 is one client (a local user can
/// use any loopback source address on Linux); IPv6 by its /64.
fn auth_client(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) if v4.is_loopback() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(
            u128::from(v6) & (u128::MAX << (128 - AUTH_V6_PREFIX)),
        )),
    }
}

/// The host itself: 127/8, `::1` (its /64 holds no other address that can
/// be a source on a network) and requests without `ConnectInfo`. Takes
/// what [`auth_client`] returns.
fn is_host_client(client: Option<IpAddr>) -> bool {
    match client {
        None => true,
        Some(IpAddr::V4(v4)) => v4.is_loopback(),
        Some(IpAddr::V6(v6)) => v6.is_unspecified(),
    }
}

/// How a client is shown in log lines (`2001:db8::/64`, `127.0.0.0/8`).
fn auth_client_label(client: Option<IpAddr>) -> String {
    match client {
        None => "unknown".into(),
        Some(IpAddr::V4(v4)) if v4.is_loopback() => "127.0.0.0/8".into(),
        Some(IpAddr::V4(v4)) => v4.to_string(),
        Some(IpAddr::V6(v6)) => format!("{v6}/{AUTH_V6_PREFIX}"),
    }
}

#[derive(Debug)]
struct AuthEntry {
    window_start: Instant,
    failures: u32,
    blocked_until: Option<Instant>,
    lockouts: u32,
}

impl AuthEntry {
    fn new(now: Instant) -> Self {
        Self {
            window_start: now,
            failures: 0,
            blocked_until: None,
            lockouts: 0,
        }
    }

    /// When both the lockout and the failure window are over (the entry
    /// can then be evicted). Only ever moves later for a given entry.
    fn expires(&self) -> Instant {
        let window_end = self.window_start + AUTH_WINDOW;
        self.blocked_until.map_or(window_end, |u| u.max(window_end))
    }

    /// Remaining lockout.
    fn locked_for(&self, now: Instant) -> Option<Duration> {
        self.blocked_until
            .and_then(|u| u.checked_duration_since(now))
            .filter(|d| !d.is_zero())
    }

    /// Counts a failure; the lockout it causes, if any.
    fn fail(&mut self, now: Instant) -> Option<Duration> {
        if now.duration_since(self.window_start) >= AUTH_WINDOW {
            self.window_start = now;
            self.failures = 0;
        }
        self.failures += 1;
        if self.failures < AUTH_MAX_FAILURES {
            return None;
        }
        let lock = (AUTH_LOCKOUT * 2u32.saturating_pow(self.lockouts.min(4))).min(AUTH_MAX_LOCKOUT);
        self.lockouts += 1;
        self.failures = 0;
        self.window_start = now;
        self.blocked_until = Some(now + lock);
        Some(lock)
    }
}

/// What [`AuthThrottle::failure`] did with a failed authentication.
#[derive(Debug, PartialEq, Eq)]
enum AuthFailure {
    /// Counted for the client, which is not locked out (yet).
    Counted,
    /// Counted, and the client is locked out from now on for this long.
    LockedOut(Duration),
    /// Counted in the entry shared by the clients beyond the full table,
    /// which is not locked (yet).
    Shared,
    /// Counted in the shared entry, which is locked from now on for this
    /// long.
    SharedLockedOut(Duration),
}

/// Failure entries by client, at most `max`.
struct AuthTable {
    entries: HashMap<Option<IpAddr>, AuthEntry>,
    max: usize,
    /// No entry expires before this instant (a lower bound), so a full
    /// table is only swept when the sweep can evict something.
    next_expiry: Instant,
}

impl AuthTable {
    fn new(max: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max,
            next_expiry: Instant::now(),
        }
    }

    /// Whether another client can get an entry; a full table first evicts
    /// the entries whose lockout and failure window are both over.
    fn has_room(&mut self, now: Instant) -> bool {
        if self.entries.len() < self.max {
            return true;
        }
        if now < self.next_expiry {
            return false;
        }
        self.entries.retain(|_, e| e.expires() > now);
        self.next_expiry = self
            .entries
            .values()
            .map(AuthEntry::expires)
            .min()
            .unwrap_or(now);
        self.entries.len() < self.max
    }

    /// Counts a failure of `client`, which has an entry here or for which
    /// [`AuthTable::has_room`] was just true.
    fn fail(&mut self, client: Option<IpAddr>, now: Instant) -> Option<Duration> {
        self.entries
            .entry(client)
            .or_insert_with(|| {
                self.next_expiry = self.next_expiry.min(now + AUTH_WINDOW);
                AuthEntry::new(now)
            })
            .fail(now)
    }
}

/// The clients that passed authentication completely within
/// [`AUTH_KNOWN_FOR`], at most [`AUTH_MAX_KNOWN`] (memory only).
#[derive(Default)]
struct KnownClients {
    /// client -> (last authenticated, its key in `order`).
    seen: HashMap<IpAddr, (Instant, u64)>,
    /// Least recently authenticated first.
    order: BTreeMap<u64, IpAddr>,
    counter: u64,
}

impl KnownClients {
    fn contains(&self, client: IpAddr, now: Instant) -> bool {
        self.seen
            .get(&client)
            .is_some_and(|(at, _)| now.duration_since(*at) < AUTH_KNOWN_FOR)
    }

    fn remember(&mut self, client: IpAddr, now: Instant) {
        self.counter += 1;
        if let Some((_, old)) = self.seen.insert(client, (now, self.counter)) {
            self.order.remove(&old);
        }
        self.order.insert(self.counter, client);
        while let Some((&first, &oldest)) = self.order.first_key_value() {
            if self.seen.len() <= AUTH_MAX_KNOWN && self.contains(oldest, now) {
                break;
            }
            self.order.remove(&first);
            self.seen.remove(&oldest);
        }
    }
}

struct AuthClients {
    /// Every client but those of the next two, at most
    /// [`AUTH_MAX_CLIENTS`].
    table: AuthTable,
    /// The clients of [`is_host_client`].
    host: AuthTable,
    /// Clients that were in `known` at their first failure, at most
    /// [`AUTH_MAX_KNOWN`]. An entry stays until it expires, also when its
    /// client is forgotten meanwhile.
    known_table: AuthTable,
    known: KnownClients,
    /// Every client without an entry, and without room for one, in the
    /// tables above.
    shared: AuthEntry,
}

impl AuthClients {
    /// The table that holds the entry of `client`, or has room for it;
    /// `None`: `client` comes under the shared entry.
    fn table_of(&mut self, client: Option<IpAddr>, now: Instant) -> Option<&mut AuthTable> {
        if is_host_client(client) {
            return Some(&mut self.host);
        }
        if self.table.entries.contains_key(&client) {
            return Some(&mut self.table);
        }
        let known = client.is_some_and(|c| self.known.contains(c, now));
        let in_known_table = match self.known_table.entries.get(&client) {
            Some(e) => known || e.expires() > now,
            None => known && self.known_table.has_room(now),
        };
        if in_known_table {
            return Some(&mut self.known_table);
        }
        if self.table.has_room(now) {
            return Some(&mut self.table);
        }
        None
    }
}

/// Throttle of failed admin authentications per client (bounded memory).
///
/// Clients are the peer address when the server provides `ConnectInfo`
/// (the admin listener always does), mapped by [`auth_client`]: IPv4 by
/// address (127/8 as one client), IPv6 by /64. Requests without
/// `ConnectInfo` (a router served some other way) are one client.
///
/// [`AUTH_MAX_FAILURES`] failures within [`AUTH_WINDOW`] lock the client
/// out for [`AUTH_LOCKOUT`], doubling for each repeat up to
/// [`AUTH_MAX_LOCKOUT`]. A lockout refuses every request of the client
/// with 429, also one with a correct token: a guess made during the
/// lockout is never confirmed. The trade-off: whoever shares the client's
/// address (another local user on 127.0.0.1, the same NAT, the same IPv6
/// /64) can lock the operator out for up to 15 minutes.
///
/// At most [`AUTH_MAX_CLIENTS`] clients are tracked. When the table is
/// full, the entries whose lockout and failure window are both over are
/// evicted for a new client. If every entry is still live, the new client
/// comes under one entry shared by all such clients, with the limits of a
/// client: however many there are, together they get
/// [`AUTH_MAX_FAILURES`] failures per [`AUTH_WINDOW`], then all of them
/// are locked out. The shared lockout only applies while the table is full:
/// once there is room, a new client gets an entry of its own again. The
/// shared entry is never evicted, so its lockouts go on doubling while
/// the table's entries come and go; it starts afresh after
/// [`AUTH_MAX_LOCKOUT`] without a failure.
///
/// Whoever fills the table can keep the shared entry locked, so two kinds
/// of client never come under it and are throttled on their own:
///
/// - the host itself ([`is_host_client`]);
/// - a client that passed authentication completely (token, its networks,
///   second factor) within [`AUTH_KNOWN_FOR`], see [`KnownClients`]. Their
///   failures have [`AUTH_MAX_KNOWN`] entries of their own. Those are not
///   dropped when the client is forgotten, and a known client that finds
///   them all live is treated like any other: an administrator who uses
///   many addresses gains no further attempts that way.
///
/// What remains: an administrator from a new address is locked out while
/// somebody keeps the table full and the shared entry locked; the host
/// itself still has access.
///
/// Memory: at most 4096 + 1024 + 3 + 1 failure entries and 1024 known
/// clients, under 1 MiB in all. Under the mutex: a fixed number of map
/// operations (O(log 1024) for the order of the known clients) and the
/// sweep of a full table, which runs only when an entry may have expired.
struct AuthThrottle {
    clients: Mutex<AuthClients>,
    /// One audit row per interval for failed / throttled requests.
    audit: LogThrottle,
    /// One "table full" warning per interval.
    full_log: LogThrottle,
}

impl AuthThrottle {
    fn new() -> Self {
        Self {
            clients: Mutex::new(AuthClients {
                table: AuthTable::new(AUTH_MAX_CLIENTS),
                host: AuthTable::new(AUTH_HOST_CLIENTS),
                known_table: AuthTable::new(AUTH_MAX_KNOWN),
                known: KnownClients::default(),
                shared: AuthEntry::new(Instant::now()),
            }),
            audit: LogThrottle::new(Duration::from_secs(10)),
            full_log: LogThrottle::new(AUTH_FULL_LOG_EVERY),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, AuthClients> {
        self.clients.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Remaining lockout of the client `peer` belongs to.
    fn blocked(&self, peer: Option<IpAddr>) -> Option<Duration> {
        self.blocked_at(peer, Instant::now())
    }

    fn blocked_at(&self, peer: Option<IpAddr>, now: Instant) -> Option<Duration> {
        let client = peer.map(auth_client);
        let mut c = self.lock();
        match c.table_of(client, now) {
            Some(table) => table.entries.get(&client)?.locked_for(now),
            None => c.shared.locked_for(now),
        }
    }

    /// Counts a failed authentication of the client `peer` belongs to.
    fn failure(&self, peer: Option<IpAddr>) -> AuthFailure {
        self.failure_at(peer, Instant::now())
    }

    fn failure_at(&self, peer: Option<IpAddr>, now: Instant) -> AuthFailure {
        let client = peer.map(auth_client);
        let mut c = self.lock();
        if let Some(table) = c.table_of(client, now) {
            return match table.fail(client, now) {
                Some(lock) => AuthFailure::LockedOut(lock),
                None => AuthFailure::Counted,
            };
        }
        if now.duration_since(c.shared.expires()) >= AUTH_MAX_LOCKOUT {
            c.shared = AuthEntry::new(now);
        }
        match c.shared.fail(now) {
            Some(lock) => AuthFailure::SharedLockedOut(lock),
            None => AuthFailure::Shared,
        }
    }

    /// Remembers the client `peer` belongs to. Only for a request that
    /// passed every authentication step.
    fn authenticated(&self, peer: Option<IpAddr>) {
        self.authenticated_at(peer, Instant::now());
    }

    fn authenticated_at(&self, peer: Option<IpAddr>, now: Instant) {
        let client = peer.map(auth_client);
        // The host is never under the shared entry anyway.
        if let Some(c) = client.filter(|c| !is_host_client(Some(*c))) {
            self.lock().known.remember(c, now);
        }
    }
}

/// True for requests that change state (audited before they run).
fn is_mutating(method: &Method, path: &str) -> bool {
    !(matches!(*method, Method::GET | Method::HEAD)
        || (*method == Method::POST && path == "/admin/audit/verify"))
}

/// Engaging a halt (`POST /admin/halts`) runs even when its audit row
/// cannot be written: an emergency stop must not wait for the audit
/// database (a full disk is a common part of an incident). Only a halt
/// that takes service away is accepted then: the route checks, under the
/// board's lock, that it covers at least what the target's halt in effect
/// covers ([`AuditUnavailable`]). It is still logged here, handed to the
/// audit sink (SIEM) like every admin request, and reported as a
/// `system.halted` event (SIEM, notifications). Releasing a halt, like
/// every other change, is refused without its audit row.
fn engages_halt(method: &Method, path: &str) -> bool {
    *method == Method::POST && path == "/admin/halts"
}

/// Set on a request that runs although its audit row could not be written
/// (see [`engages_halt`]).
#[derive(Clone, Copy, Debug)]
pub(crate) struct AuditUnavailable;

async fn auth_and_audit(State(st): State<AdminState>, mut req: Request, next: Next) -> Response {
    let facts = RequestFacts::of(&req);
    let peer = facts.peer;
    if let Some(wait) = st.auth_failures.blocked(peer) {
        audit_rejection(&st, &facts, 429).await;
        return ApiError::TooMany(
            "too many failed authentication attempts".into(),
            Some(wait.as_secs().max(1)),
        )
        .into_response();
    }
    let bearer = bearer_of(
        req.headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok()),
    )
    .map(str::to_string);
    let now = st.history.store().now();
    // One load of the token set (and its single sign-on authenticator)
    // for the whole check.
    let access = st.access.0.load_full();
    let token = match authenticate(&access, bearer.as_deref()) {
        // An expired token is answered exactly like an unknown one (401,
        // counted as a failed login); only the server log says why.
        Some(t) if t.is_expired(now) => {
            tracing::warn!(
                admin_id = %t.id,
                expires_at = %t.expires_at.map(datetime::format_rfc3339).unwrap_or_default(),
                peer = ?peer,
                "admin API: token expired; request refused as unauthorized"
            );
            None
        }
        Some(t) => Some(t),
        // No admin token: maybe a token of the identity provider.
        None => match (&access.sso.0, bearer.as_deref()) {
            (Some(sso), Some(b)) => authenticate_sso(sso, b, peer).await,
            _ => None,
        },
    };
    let Some(token) = token else {
        count_failure(&st, peer);
        audit_rejection(&st, &facts, 401).await;
        return unauthorized(json!({"error": "unauthorized"}));
    };
    let admin_id = token.id.clone();
    let endpoint = facts.endpoint();
    let query = (!facts.query.is_empty()).then(|| facts.query.clone());
    let store = st.history.store();

    // Authenticated from here on: refusals are audited with the admin id.
    let route = req.extensions().get::<MatchedPath>().map(|m| m.as_str());
    let required = rbac::required_role(req.method(), route);
    let mut mfa_session = None;
    let mut idle_key = None;
    let denied = 'check: {
        if !token.allowed_ips.is_empty() && !ip_allowed(&token.allowed_ips, peer) {
            break 'check Some(Denied::Address);
        }
        // Before the second factor: a console session past its idle limit
        // must not use an open second-factor session.
        match st.console_idle(&token, req.headers(), peer, now) {
            Ok(key) => idle_key = key,
            Err(why) => break 'check Some(why),
        }
        match st.second_factor(
            &token,
            otp_of(req.headers()),
            peer,
            now,
            access.mfa_session_minutes,
            access.mfa_single_session,
        ) {
            Ok(session) => mfa_session = session,
            Err(why) => break 'check Some(why),
        }
        if !rbac::satisfies(token.role, required) {
            break 'check Some(Denied::Role { required });
        }
        None
    };
    drop(access);
    // Authentication is complete (token, its networks, second factor):
    // this is the administrator's latest access, also when the role then
    // refuses the request. Refused tokens, codes and networks never count.
    let previous = match denied {
        None | Some(Denied::Role { .. }) => {
            st.auth_failures.authenticated(peer);
            st.record_access(&admin_id, now, peer)
        }
        Some(_) => None,
    };
    if let Some(why) = denied {
        // A wrong code is a failed login (codes cannot be guessed); a
        // missing one is not.
        if matches!(why, Denied::OtpInvalid(_)) {
            count_failure(&st, peer);
        }
        let status = why.status();
        let detail = why.detail(&token, query.as_deref());
        tracing::warn!(
            target: "shield::audit",
            admin_id = %admin_id,
            role = token.role.as_str(),
            endpoint = %endpoint,
            peer = ?peer,
            reason = %detail,
            cause = why.cause(),
            problem = token.totp_problem().unwrap_or_default(),
            "admin request denied"
        );
        if let Err(e) = store
            .log_admin_access_from(
                &admin_id,
                &endpoint,
                Some(&detail),
                Some(status.as_u16()),
                peer,
            )
            .await
        {
            tracing::error!(error = %e, "failed to write admin access log");
        }
        st.emit(|| {
            facts.record(
                now,
                Some(&token),
                status.as_u16(),
                AdminAuditOutcome::Denied,
            )
        });
        let mut resp = if status == StatusCode::UNAUTHORIZED {
            unauthorized(why.body(&token))
        } else {
            (status, Json(why.body(&token))).into_response()
        };
        if let Some(secs) = why.retry_after() {
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(secs));
        }
        return resp;
    }

    // Accepted: the console session's clock takes the reported input.
    if let Some(key) = idle_key {
        st.idle_table()
            .touch(&key, now, idle::reported_idle(req.headers()));
    }
    req.extensions_mut().insert(AdminId(admin_id.clone()));
    req.extensions_mut().insert(AdminPrincipal {
        id: admin_id.clone(),
        role: token.role,
        expires_at: token.expires_at,
        mfa: token.has_mfa(),
        mfa_session_expires_at: mfa_session,
    });
    req.extensions_mut()
        .insert(RequestContext { peer, previous });
    // State-changing requests are audited before they run; if the audit
    // row cannot be written the action is refused (reads still work).
    if is_mutating(req.method(), req.uri().path()) {
        if !st.history.is_persistent() {
            tracing::warn!(
                target: "shield::audit",
                admin_id = %admin_id,
                endpoint = %endpoint,
                "admin action while history is degraded (audit row kept in memory only)"
            );
        }
        if let Err(e) = store
            .log_admin_access_from(&admin_id, &endpoint, query.as_deref(), None, peer)
            .await
        {
            if engages_halt(req.method(), req.uri().path()) {
                // Runs, restricted to a halt at least as strict as the one
                // in effect; the audit sink gets its record below.
                tracing::error!(
                    target: "shield::audit",
                    error = %e,
                    admin_id = %admin_id,
                    endpoint = %endpoint,
                    "cannot write the admin audit log; engaging the halt anyway (only one at \
                     least as strict as the halt in effect)"
                );
                req.extensions_mut().insert(AuditUnavailable);
            } else {
                tracing::error!(error = %e, endpoint = %endpoint, "cannot write the admin audit log; refusing a state-changing request");
                let resp = ApiError::Unavailable(
                    "admin audit log unavailable; state-changing requests are refused",
                )
                .into_response();
                st.emit(|| {
                    facts.record(
                        st.history.store().now(),
                        Some(&token),
                        resp.status().as_u16(),
                        AdminAuditOutcome::Allowed,
                    )
                });
                return resp;
            }
        }
    }
    let resp = next.run(req).await;
    let status = resp.status().as_u16();
    if let Err(e) = store
        .log_admin_access_from(&admin_id, &endpoint, query.as_deref(), Some(status), peer)
        .await
    {
        tracing::error!(error = %e, "failed to write admin access log");
    }
    st.emit(|| {
        facts.record(
            st.history.store().now(),
            Some(&token),
            status,
            AdminAuditOutcome::Allowed,
        )
    });
    resp
}

/// A 401 with `body` (and `WWW-Authenticate: Bearer`).
fn unauthorized(body: Value) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer")],
        Json(body),
    )
        .into_response()
}

/// Counts a failed login of the client `peer` belongs to (lockout) and
/// logs a lockout, and once a minute that the table is full.
fn count_failure(st: &AdminState, peer: Option<IpAddr>) {
    match st.auth_failures.failure(peer) {
        AuthFailure::Counted => {}
        AuthFailure::LockedOut(lock) => tracing::warn!(
            peer = ?peer,
            client = %auth_client_label(peer.map(auth_client)),
            lockout_s = lock.as_secs(),
            "admin API: too many failed authentications; client locked out"
        ),
        AuthFailure::Shared => {
            if let Some(suppressed) = st.auth_failures.full_log.admit() {
                tracing::warn!(
                    peer = ?peer,
                    tracked = AUTH_MAX_CLIENTS,
                    suppressed,
                    "admin API: failed-authentication table is full (every tracked client \
                     failed within the last minute or is locked out); further clients now \
                     share one limit"
                );
            }
        }
        // At least AUTH_MAX_FAILURES failures apart: not rate limited.
        AuthFailure::SharedLockedOut(lock) => tracing::warn!(
            peer = ?peer,
            tracked = AUTH_MAX_CLIENTS,
            lockout_s = lock.as_secs(),
            "admin API: too many failed authentications from clients beyond the full table; \
             clients without an entry of their own are locked out while the table is full \
             (not this host, nor clients that authenticated in the last 7 days)"
        ),
    }
}

/// Why an authenticated request is refused (403, or 401 for the second
/// factor).
enum Denied {
    /// The peer is outside the token's `allowed_ips`.
    Address,
    /// The token needs a one-time code and the request has none (and no
    /// session).
    OtpRequired,
    /// The one-time code is wrong, malformed or replayed (the cause, for
    /// the server log only).
    OtpInvalid(&'static str),
    /// The token's codes are locked out (too many wrong ones, from any
    /// address) for this long: the code was not checked.
    OtpLocked(SignedDuration),
    /// The token's `totp_secret_file` cannot be used.
    OtpUnavailable,
    /// The token's role is below the route's.
    Role { required: AdminRole },
    /// A console session past `admin.console.idle_minutes` ([`idle`]).
    ConsoleIdle,
    /// A console request without a session id ([`idle::SESSION_HEADER`]).
    ConsoleSession,
}

impl Denied {
    fn status(&self) -> StatusCode {
        match self {
            Denied::Address | Denied::Role { .. } => StatusCode::FORBIDDEN,
            Denied::OtpRequired
            | Denied::OtpInvalid(_)
            | Denied::OtpUnavailable
            | Denied::ConsoleIdle
            | Denied::ConsoleSession => StatusCode::UNAUTHORIZED,
            Denied::OtpLocked(_) => StatusCode::TOO_MANY_REQUESTS,
        }
    }

    /// `Retry-After` seconds of the answer, if it has one.
    fn retry_after(&self) -> Option<u64> {
        match self {
            Denied::OtpLocked(wait) => {
                Some(u64::try_from(wait.whole_seconds()).unwrap_or(0).max(1))
            }
            _ => None,
        }
    }

    /// For the server log only.
    fn cause(&self) -> &'static str {
        match self {
            Denied::OtpInvalid(c) => c,
            Denied::OtpLocked(_) => "token_codes_locked",
            _ => "",
        }
    }

    /// `admin_access_log.query` of the refused request: starts with
    /// `denied <reason>`, then the request's own query (if any).
    fn detail(&self, token: &AdminToken, query: Option<&str>) -> String {
        let mut d = match self {
            Denied::Address => format!("denied {DENIED_TOKEN_IP}"),
            Denied::OtpRequired => format!("denied {OTP_REQUIRED}"),
            Denied::OtpInvalid(_) => format!("denied {OTP_INVALID}"),
            Denied::OtpLocked(_) => format!("denied {OTP_LOCKED}"),
            Denied::OtpUnavailable => format!("denied {OTP_UNAVAILABLE}"),
            Denied::ConsoleIdle => format!("denied {}", idle::CONSOLE_IDLE),
            Denied::ConsoleSession => format!("denied {}", idle::CONSOLE_SESSION_REQUIRED),
            Denied::Role { required } => format!(
                "denied {DENIED_ROLE}: required={} role={}",
                required.as_str(),
                token.role.as_str()
            ),
        };
        if let Some(q) = query.filter(|q| !q.is_empty()) {
            d.push_str("; query=");
            d.push_str(q);
        }
        d
    }

    fn body(&self, token: &AdminToken) -> Value {
        match self {
            Denied::Address => json!({"error": "forbidden", "reason": DENIED_TOKEN_IP}),
            Denied::OtpRequired => json!({"error": OTP_REQUIRED}),
            Denied::OtpInvalid(_) => json!({"error": OTP_INVALID}),
            // The answer of every lockout (the console and the `shield`
            // commands show it as one).
            Denied::OtpLocked(_) => json!({
                "error": "too many failed authentication attempts",
                "reason": OTP_LOCKED,
            }),
            Denied::OtpUnavailable => json!({"error": OTP_UNAVAILABLE}),
            Denied::ConsoleIdle => json!({"error": idle::CONSOLE_IDLE}),
            Denied::ConsoleSession => json!({"error": idle::CONSOLE_SESSION_REQUIRED}),
            Denied::Role { required } => json!({
                "error": "forbidden",
                "reason": DENIED_ROLE,
                "required_role": required.as_str(),
                "role": token.role.as_str(),
            }),
        }
    }
}

/// `reason` of a 403 for a token used outside its `allowed_ips`.
const DENIED_TOKEN_IP: &str = "token_ip_not_allowed";
/// `reason` of a 403 for a role below the route's.
const DENIED_ROLE: &str = "insufficient_role";
/// `error` of a 401: the token needs a one-time code (`X-Shield-OTP`).
pub const OTP_REQUIRED: &str = "otp_required";
/// `error` of a 401: the one-time code is wrong, malformed or used.
pub const OTP_INVALID: &str = "otp_invalid";
/// `error` of a 401: the token's `totp_secret_file` cannot be used.
pub const OTP_UNAVAILABLE: &str = "otp_unavailable";
/// Reason in the audit trail (`denied otp_locked`, status 429): the
/// token's one-time codes are locked out after too many wrong ones.
const OTP_LOCKED: &str = "otp_locked";

/// Audit row (and audit-sink record) for a failed / throttled
/// authentication: at most one per interval (with the number held back),
/// never the presented token.
async fn audit_rejection(st: &AdminState, facts: &RequestFacts, status: u16) {
    let Some(suppressed) = st.auth_failures.audit.admit() else {
        return;
    };
    st.emit(|| {
        facts.record(
            st.history.store().now(),
            None,
            status,
            AdminAuditOutcome::Unauthenticated,
        )
    });
    let peer = facts.peer;
    let who = peer.map_or_else(|| "unknown".to_string(), |p| p.to_string());
    let detail = format!(
        "{} from {who}; suppressed={suppressed}",
        if status == 429 {
            "throttled"
        } else {
            "unauthorized"
        }
    );
    tracing::warn!(peer = %who, status, suppressed, "admin request rejected (authentication)");
    if let Err(e) = st
        .history
        .store()
        .log_admin_access_from(
            REJECTED_ADMIN_ID,
            &facts.endpoint_printable(),
            Some(&detail),
            Some(status),
            peer,
        )
        .await
    {
        tracing::error!(error = %e, "failed to write admin access log");
    }
}

// ---------------------------------------------------------------- whoami

/// `GET /admin/whoami` (any role): the calling token's id, role, expiry,
/// second factor (`mfa`, and `mfa_session_expires_at` when the request
/// was accepted in or opened a session), permissions (`"METHOD /route"`,
/// see [`rbac::PERMISSIONS`]) and `previous_access` (`{"ts",
/// "client_ip"}` of the administrator's authenticated request before this
/// one, or null; memory only).
async fn whoami(
    Extension(me): Extension<AdminPrincipal>,
    Extension(ctx): Extension<RequestContext>,
) -> ApiResult {
    let mut doc = json!({
        "id": me.id,
        "role": me.role.as_str(),
        "expires_at": me.expires_at.map(Rfc3339),
        "mfa": me.mfa,
        "permissions": rbac::permissions_of(me.role),
        "previous_access": ctx.previous.map(|a| json!({
            "ts": Rfc3339(a.ts),
            "client_ip": a.peer.map(|p| p.to_string()),
        })),
    });
    if let Some(end) = me.mfa_session_expires_at {
        doc["mfa_session_expires_at"] = json!(Rfc3339(end));
    }
    Ok(Json(doc))
}

/// `POST /admin/session/end` (any role): ends the second-factor session of
/// the calling token from the calling address, so that the next request
/// of that token from there needs a new one-time code. `{"ended": true}`
/// when the request was accepted in a session (or opened one with its
/// code) and that session is now over; `{"ended": false}` when there was
/// none (a token without a second factor, a single sign-on token, a
/// request without `ConnectInfo`). An expired session never gets here: the
/// request is refused with 401 `otp_required` like any other (the caller
/// takes that as "already ended"). Other addresses of the token, other
/// tokens and the replay record of used codes are left as they are.
async fn end_session(
    State(st): State<AdminState>,
    Extension(me): Extension<AdminPrincipal>,
    Extension(ctx): Extension<RequestContext>,
) -> ApiResult {
    let removed = ctx.peer.is_some_and(|p| st.mfa_table().end(&me.id, p));
    let ended = removed && me.mfa_session_expires_at.is_some();
    tracing::info!(
        target: "shield::audit",
        admin_id = %me.id,
        peer = ?ctx.peer,
        ended,
        "admin API: second-factor session end requested"
    );
    Ok(Json(json!({ "ended": ended })))
}

// ---------------------------------------------------------------- events

async fn list_events(State(st): State<AdminState>, Query(f): Query<EventFilter>) -> ApiResult {
    let page = st.history.store().list_events(&f).await?;
    Ok(Json(json!({
        "items": page.items.iter().map(|e| e.to_json()).collect::<Vec<_>>(),
        "next_cursor": page.next_cursor,
    })))
}

/// `GET /admin/requests`: the access records (one per finished API
/// request: who, when, from which address, route, model, result, tokens,
/// latency; never the prompt), newest first. Filters: `from`, `to`
/// (RFC 3339), `ip`, `user_id`, `key_id`, `model`, `verdict` (`allow`,
/// `alert`, `redact`, `block`, `error`), `status`; paging with `limit`
/// and `cursor`.
async fn list_requests(
    State(st): State<AdminState>,
    Query(f): Query<RequestLogFilter>,
) -> ApiResult {
    if let Some(v) = &f.verdict {
        if !["allow", "alert", "redact", "block", "error"].contains(&v.as_str()) {
            return Err(ApiError::BadRequest(
                "verdict must be one of allow, alert, redact, block, error".into(),
            ));
        }
    }
    let page = st.history.store().list_request_log(&f).await?;
    Ok(Json(json!({
        "items": page.items,
        "next_cursor": page.next_cursor,
    })))
}

async fn get_event(State(st): State<AdminState>, Path(id): Path<String>) -> ApiResult {
    let d = st
        .history
        .store()
        .get_event(&id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let mut v = d.event.to_json();
    v["findings"] = to_value(&d.findings);
    v["deliveries"] = to_value(&d.deliveries);
    v["payload"] = d.event.payload();
    Ok(Json(v))
}

/// `GET /admin/events/{id}/raw` (admin only): the raw request body kept
/// for an event (`history.store_raw`; at most its first MiB), decrypted.
/// 404 when the event has none: raw storage is off, the event is not an
/// attack detection, or the body has passed its retention. The body is
/// what the client sent, so it can hold personal data: every read is in
/// the admin audit trail like any other request.
async fn get_event_raw(State(st): State<AdminState>, Path(id): Path<String>) -> ApiResult {
    let store = st.history.store();
    let d = store.get_event(&id).await?.ok_or(ApiError::NotFound)?;
    let raw_ref = d.event.row.raw_ref.as_deref().ok_or(ApiError::NotFound)?;
    let body = match store.read_raw(raw_ref).await {
        Ok(Some(b)) => b,
        Ok(None) => return Err(ApiError::NotFound),
        Err(HistoryError::Tampered(e)) => {
            tracing::error!(
                target: "shield::audit",
                error = %e,
                event_id = %id,
                "a stored raw request failed its integrity check"
            );
            return Err(ApiError::Unavailable(
                "the stored raw request failed its integrity check: it does not belong to this event (the history database was changed outside Shield)",
            ));
        }
        Err(e) => {
            tracing::error!(error = %e, "cannot read a stored raw request");
            return Err(ApiError::Unavailable(
                "the stored raw request cannot be decrypted (check history.raw_encryption_key_file)",
            ));
        }
    };
    Ok(Json(json!({
        "event_id": d.event.row.id,
        "request_id": d.event.row.request_id,
        "bytes": body.len(),
        "body": String::from_utf8_lossy(&body),
    })))
}

#[derive(Deserialize)]
struct StatsQuery {
    group_by: Option<StatsGroup>,
    #[serde(default, with = "shield_core::datetime::serde_rfc3339::option")]
    from: Option<UtcDateTime>,
    #[serde(default, with = "shield_core::datetime::serde_rfc3339::option")]
    to: Option<UtcDateTime>,
}

async fn stats(State(st): State<AdminState>, Query(q): Query<StatsQuery>) -> ApiResult {
    let group = q.group_by.unwrap_or(StatsGroup::Category);
    let rows = st.history.store().stats(group, q.from, q.to).await?;
    Ok(Json(json!({ "items": rows })))
}

#[derive(Deserialize)]
struct TopQuery {
    days: Option<u32>,
    limit: Option<u32>,
}

async fn top_attackers(State(st): State<AdminState>, Query(q): Query<TopQuery>) -> ApiResult {
    let rows = st
        .history
        .store()
        .top_attackers(q.days.unwrap_or(7), q.limit.unwrap_or(20))
        .await?;
    Ok(Json(json!({ "items": rows })))
}

// ---------------------------------------------------------------- blocks

#[derive(Deserialize)]
struct BlocksQuery {
    #[allow(dead_code)]
    active: Option<bool>,
}

async fn list_blocks(State(st): State<AdminState>, Query(_q): Query<BlocksQuery>) -> ApiResult {
    // Only active blocks are listed here; past ones are in /admin/blocks/history.
    let items = match &st.blocks {
        Some(b) => to_value(&b.active_entries()),
        None => to_value(&st.history.store().active_blocks().await?),
    };
    Ok(Json(json!({ "items": items })))
}

#[derive(Deserialize)]
struct HistoryQuery {
    target: Option<String>,
    cursor: Option<String>,
    limit: Option<u32>,
}

async fn block_history(State(st): State<AdminState>, Query(q): Query<HistoryQuery>) -> ApiResult {
    let page = st
        .history
        .store()
        .block_history(q.target.as_deref(), q.cursor.as_deref(), q.limit)
        .await?;
    Ok(Json(to_value(&page)))
}

#[derive(Deserialize, Default)]
struct ReleaseBody {
    note: Option<String>,
}

/// Max length of a free-text reason / note.
const MAX_NOTE: usize = 500;
/// Longest manual block with an explicit duration (10 years).
const MAX_BLOCK_SECS: u64 = 10 * 365 * 24 * 3600;

fn check_note(note: Option<String>) -> Result<Option<String>, ApiError> {
    match note {
        Some(n) if n.chars().count() > MAX_NOTE => Err(ApiError::BadRequest(format!(
            "reason/note longer than {MAX_NOTE} characters"
        ))),
        other => Ok(other.filter(|n| !n.trim().is_empty())),
    }
}

fn principal_ip(p: &Principal) -> IpAddr {
    match p {
        Principal::Ip(ip) => *ip,
        _ => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    }
}

async fn release_block(
    State(st): State<AdminState>,
    Extension(admin): Extension<AdminId>,
    Path(target): Path<String>,
    body: Option<Json<ReleaseBody>>,
) -> ApiResult {
    let note = check_note(body.and_then(|b| b.0.note))?;
    do_release(&st, &admin.0, &target, note).await
}

/// `DELETE /admin/blocks/{target}`: revoke a block (same as release).
async fn revoke_block(
    State(st): State<AdminState>,
    Extension(admin): Extension<AdminId>,
    Path(target): Path<String>,
    body: Option<Json<ReleaseBody>>,
) -> ApiResult {
    let note = check_note(body.and_then(|b| b.0.note))?;
    do_release(&st, &admin.0, &target, note).await
}

async fn do_release(st: &AdminState, actor: &str, target: &str, note: Option<String>) -> ApiResult {
    let principal: Principal = target.parse().map_err(ApiError::BadRequest)?;
    let (principal, level) = match &st.blocks {
        Some(b) => {
            let r = b
                .release(&principal, actor, note)
                .ok_or(ApiError::NotFound)?;
            (r.target, r.level)
        }
        None => {
            let key = principal.to_string();
            let row = st
                .history
                .store()
                .active_blocks()
                .await?
                .into_iter()
                .find(|r| r.target == key)
                .ok_or(ApiError::NotFound)?;
            st.history.record_block(BlockOp::Remove {
                target: key,
                action: "released",
                actor: actor.to_string(),
                note,
                at: st.history.store().now(),
            })?;
            (principal, row.level.clamp(1, 255) as u8)
        }
    };
    let ev = SecurityEvent::new(
        EventKind::PrincipalReleased,
        Source::from_peer(principal_ip(&principal)),
        Stage::Transport,
        Action::Allow,
    )
    .with_severity(Severity::Info)
    .with_reason("released by admin")
    .with_block(Some(BlockInfo {
        target: principal.clone(),
        level,
        until: None,
        strike_count: 0,
    }));
    let _ = st.history.try_record(&ev);
    Ok(Json(
        json!({ "released": principal.to_string(), "level": level }),
    ))
}

/// `POST /admin/blocks/{target}/forgive`: releases the principal's
/// blocks if any and, also without an active block, clears its strikes and
/// escalation history (the next block starts at level 1) and its
/// cumulative risk state (release hooks), e.g. after fixing a client that
/// produced false positives. Audited like a release (`forgiven` /
/// `released` audit row, `principal.released` event).
async fn forgive_block(
    State(st): State<AdminState>,
    Extension(admin): Extension<AdminId>,
    Path(target): Path<String>,
    body: Option<Json<ReleaseBody>>,
) -> ApiResult {
    let note = check_note(body.and_then(|b| b.0.note))?;
    let blocks = st
        .blocks
        .as_ref()
        .ok_or(ApiError::Unavailable("auto-block is not running"))?;
    let principal: Principal = target.parse().map_err(ApiError::BadRequest)?;
    let f = blocks.forgive(&principal, &admin.0, note);
    let ev = SecurityEvent::new(
        EventKind::PrincipalReleased,
        Source::from_peer(principal_ip(&f.target)),
        Stage::Transport,
        Action::Allow,
    )
    .with_severity(Severity::Info)
    .with_reason(if f.released_level.is_some() {
        "released and forgiven by admin"
    } else {
        "forgiven by admin"
    })
    .with_block(Some(BlockInfo {
        target: f.target.clone(),
        level: f.released_level.unwrap_or(0),
        until: None,
        strike_count: 0,
    }));
    let _ = st.history.try_record(&ev);
    Ok(Json(json!({
        "forgiven": f.target.to_string(),
        "released_level": f.released_level,
        "reset": f.reset,
    })))
}

/// Body of `POST /admin/blocks`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBlock {
    /// `key:<id>`, `user:<id>` or `ip:<addr>`.
    target: String,
    /// Block duration in seconds; omit (and omit `until`) for an indefinite
    /// block that needs an explicit release (key/user revocation).
    duration_secs: Option<u64>,
    /// Absolute expiry (RFC 3339), alternative to `duration_secs`.
    #[serde(default, with = "shield_core::datetime::serde_rfc3339::option")]
    until: Option<UtcDateTime>,
    reason: Option<String>,
}

/// `POST /admin/blocks`: manual block of a key, user or IP.
async fn create_block(
    State(st): State<AdminState>,
    Extension(admin): Extension<AdminId>,
    Json(b): Json<CreateBlock>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let blocks = st
        .blocks
        .as_ref()
        .ok_or(ApiError::Unavailable("auto-block is not running"))?;
    let principal: Principal = b.target.parse().map_err(ApiError::BadRequest)?;
    let reason = check_note(b.reason)?;
    let now = st.history.store().now();
    let until = match (b.duration_secs, b.until) {
        (Some(_), Some(_)) => {
            return Err(ApiError::BadRequest(
                "give either duration_secs or until, not both".into(),
            ))
        }
        (Some(0), None) => return Err(ApiError::BadRequest("duration_secs must be > 0".into())),
        (Some(s), None) if s > MAX_BLOCK_SECS => {
            return Err(ApiError::BadRequest(format!(
                "duration_secs must be <= {MAX_BLOCK_SECS} (omit it for an indefinite block)"
            )))
        }
        (Some(s), None) => Some(datetime::saturating_add(
            now,
            SignedDuration::seconds(s as i64),
        )),
        (None, Some(u)) if u <= now => {
            return Err(ApiError::BadRequest("until must be in the future".into()))
        }
        (None, Some(u)) => Some(u),
        (None, None) => None,
    };
    let info = blocks.block_manual(principal, until, &admin.0, reason.clone());
    let action = match info.until {
        Some(until) => Action::Quarantine {
            target: info.target.clone(),
            level: info.level,
            until,
        },
        None => Action::Block {
            reason: "blocked by admin".into(),
        },
    };
    let ev = SecurityEvent::new(
        EventKind::PrincipalQuarantined,
        Source::from_peer(principal_ip(&info.target)),
        Stage::Transport,
        action,
    )
    .with_severity(Severity::Medium)
    .with_reason(reason.as_deref().unwrap_or("blocked by admin"))
    .with_block(Some(info.clone()));
    let _ = st.history.try_record(&ev);
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "target": info.target.to_string(),
            "level": info.level,
            "until": info.until.map(Rfc3339),
            "actor": admin.0,
            "reason": reason,
        })),
    ))
}

// ---------------------------------------------------------------- deliveries

#[derive(Deserialize)]
struct DeliveriesQuery {
    status: Option<String>,
    cursor: Option<String>,
    limit: Option<u32>,
}

async fn list_deliveries(
    State(st): State<AdminState>,
    Query(q): Query<DeliveriesQuery>,
) -> ApiResult {
    let page = st
        .history
        .store()
        .list_deliveries(q.status.as_deref(), q.cursor.as_deref(), q.limit)
        .await?;
    Ok(Json(to_value(&page)))
}

async fn retry_delivery(State(st): State<AdminState>, Path(id): Path<String>) -> ApiResult {
    if st.history.store().retry_delivery(&id).await? {
        Ok(Json(json!({ "retried": id })))
    } else {
        Err(ApiError::NotFound)
    }
}

// ---------------------------------------------------------------- audit

/// `GET /admin/audit/verify`: full walk of every chain (one at a time,
/// rate limited: 429 with `Retry-After`).
async fn verify_chain(State(st): State<AdminState>) -> ApiResult {
    Ok(Json(to_value(&st.history.verify_full(None).await?)))
}

/// `POST /admin/audit/verify` with a checkpoint kept outside the DB (from
/// the webhook receiver or the `shield::audit` log) as the body: verifies
/// that the chains still contain that signed head.
async fn verify_chain_against(
    State(st): State<AdminState>,
    Json(cp): Json<shield_history::Checkpoint>,
) -> ApiResult {
    Ok(Json(to_value(&st.history.verify_full(Some(&cp)).await?)))
}

/// `POST /admin/audit/checkpoint`: emit a signed checkpoint now.
async fn create_checkpoint(State(st): State<AdminState>) -> ApiResult {
    Ok(Json(to_value(&st.history.checkpoint().await?)))
}

#[derive(Deserialize)]
struct LimitQuery {
    limit: Option<u32>,
}

async fn access_log(State(st): State<AdminState>, Query(q): Query<LimitQuery>) -> ApiResult {
    let rows = st
        .history
        .store()
        .admin_access_log(q.limit.unwrap_or(100))
        .await?;
    Ok(Json(json!({ "items": rows })))
}

// ---------------------------------------------------------------- export

/// `GET /admin/export/{dataset}` (any role): see [`export`].
async fn export_report(
    State(st): State<AdminState>,
    Path(dataset): Path<String>,
    Query(q): Query<export::ExportQuery>,
) -> Result<Response, ApiError> {
    export::export(st.history.store(), &dataset, q).await
}

// ---------------------------------------------------------------- notify targets

fn url_policy(st: &AdminState) -> UrlPolicy {
    st.notifier
        .as_ref()
        .map(|n| n.url_policy().clone())
        .unwrap_or_default()
}

/// `GET /admin/notify/targets`. The webhook secret is never shown (only
/// `has_secret`). Below the admin role the URL is shown as
/// `scheme://host[:port]/...` (`url_redacted: true`): webhook URLs often
/// carry a credential in their path or query (Slack / Teams hooks,
/// `?token=`), and only an admin may change targets.
async fn list_targets(
    State(st): State<AdminState>,
    Extension(me): Extension<AdminPrincipal>,
) -> ApiResult {
    let mut items = to_value(&st.history.store().targets());
    if me.role != AdminRole::Admin {
        if let Some(rows) = items.as_array_mut() {
            for row in rows {
                if let Some(url) = row.get("url").and_then(Value::as_str) {
                    let red = redact_url(url);
                    row["url"] = Value::String(red);
                    row["url_redacted"] = Value::Bool(true);
                }
            }
        }
    }
    Ok(Json(json!({ "items": items })))
}

/// `scheme://host[:port]` of `url`, plus `/...` when anything followed
/// (path, query, fragment); user info is dropped.
fn redact_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return "...".into();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let tail = if end < rest.len() && &rest[end..] != "/" {
        "/..."
    } else {
        ""
    };
    format!("{scheme}://{host}{tail}")
}

/// Full SSRF vetting (static checks + DNS resolution) of a target URL. A
/// host that does not resolve yet is accepted: the send-time resolver
/// vets whatever it resolves to later and pins that address.
async fn vet_url(st: &AdminState, url: &str) -> Result<(), ApiError> {
    let r = match &st.notifier {
        Some(n) => n.vet_url(url).await,
        None => vet_target_url(url, &url_policy(st), &SystemLookup).await,
    };
    match r {
        Ok(()) => Ok(()),
        Err(VetError::Unresolved(e)) => {
            tracing::warn!(url, error = %e, "notify target does not resolve yet");
            Ok(())
        }
        Err(VetError::Rejected(e)) => Err(ApiError::BadRequest(e)),
    }
}

async fn create_target(
    State(st): State<AdminState>,
    Json(t): Json<NewTarget>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    vet_url(&st, &t.url).await?;
    let row = st.history.store().create_target(&t).await?;
    Ok((StatusCode::CREATED, Json(to_value(&row))))
}

async fn update_target(
    State(st): State<AdminState>,
    Path(id): Path<String>,
    Json(p): Json<TargetPatch>,
) -> ApiResult {
    if let Some(url) = &p.url {
        vet_url(&st, url).await?;
    }
    let row = st
        .history
        .store()
        .update_target(&id, &p)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(to_value(&row)))
}

async fn delete_target(
    State(st): State<AdminState>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    if st.history.store().delete_target(&id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound)
    }
}

async fn test_target(State(st): State<AdminState>, Path(id): Path<String>) -> ApiResult {
    let notifier = st
        .notifier
        .as_ref()
        .ok_or(ApiError::Unavailable("notifier not running"))?;
    let t = st.history.store().target(&id).ok_or(ApiError::NotFound)?;
    let r = notifier.send_test(&t).await?;
    Ok(Json(to_value(&r)))
}

// ---------------------------------------------------------------- metrics

/// How long the expensive `/admin/metrics` counts are reused.
const METRICS_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Deserialize)]
struct MetricsQuery {
    format: Option<String>,
}

/// `GET /admin/metrics`: JSON (default) or the Prometheus text format
/// (`?format=prometheus`, or an `Accept` header that prefers `text/plain`
/// / `application/openmetrics-text`; see [`prometheus`]).
async fn metrics(
    State(st): State<AdminState>,
    Query(q): Query<MetricsQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let accept = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok());
    let text =
        prometheus::wants_prometheus(q.format.as_deref(), accept).map_err(ApiError::BadRequest)?;
    let doc = metrics_doc(&st).await?;
    if !text {
        return Ok(Json(doc).into_response());
    }
    Ok((
        [
            (header::CONTENT_TYPE, prometheus::CONTENT_TYPE),
            (header::VARY, "Accept"),
        ],
        prometheus::render(&doc),
    )
        .into_response())
}

/// The `/admin/metrics` document (both formats render it).
async fn metrics_doc(st: &AdminState) -> Result<Value, ApiError> {
    let store = st.history.store();
    // COUNT(*) over whole tables is cached (single flight); the event
    // total comes from the chain bounds.
    let counted = {
        let mut g = st.metrics_cache.lock().await;
        match g.as_ref() {
            Some((at, v)) if at.elapsed() < METRICS_TTL => v.clone(),
            _ => {
                let deliveries: serde_json::Map<String, Value> = store
                    .delivery_counts()
                    .await?
                    .into_iter()
                    .map(|(k, n)| (k, json!(n)))
                    .collect();
                let v = json!({
                    "request_log_total": store.request_log_count().await?,
                    "deliveries": deliveries,
                });
                *g = Some((Instant::now(), v.clone()));
                v
            }
        }
    };
    let active_blocks = match &st.blocks {
        Some(b) => b.active().len(),
        None => store.active_blocks().await?.len(),
    };
    let status = st.history.status();
    let mut doc = st.with_sources(json!({
        "events_total": store.event_count_fast().await?,
        "request_log_total": counted["request_log_total"],
        "history_queue": st.history.stats().snapshot(),
        "history_mode": status.mode,
        "degraded": !status.degraded.is_empty() || !status.ok,
        "deliveries": counted["deliveries"],
        "active_blocks": active_blocks,
        "notify_targets": store.targets().len(),
        "circuits": st.notifier.as_ref().map(|n| to_value(&n.circuits())),
        "notify": st.notifier.as_ref().map(|n| to_value(&n.stats())),
        "config_reload": st.reloader.as_ref().map(|r| to_value(&r.stats())),
        "halt": st.halts.as_ref().map(|h| halts::stats_json(&h.stats())),
    }));
    if AdminState::components_degraded(&doc) {
        doc["degraded"] = json!(true);
    }
    Ok(doc)
}

// ---------------------------------------------------------------- reload

/// `POST /admin/reload`: re-reads the configuration file and applies the
/// reloadable keys (200 with the report), or keeps the running
/// configuration and explains why (422 with the report). Concurrent
/// reloads (also SIGHUP) run one after the other.
async fn reload(State(st): State<AdminState>, Extension(admin): Extension<AdminId>) -> Response {
    let Some(r) = st.reloader.clone() else {
        return ApiError::Unavailable("configuration reload is not available").into_response();
    };
    let report = r.reload(format!("admin:{}", admin.0)).await;
    let code = match report.outcome {
        ReloadOutcome::Applied => StatusCode::OK,
        ReloadOutcome::Rejected => StatusCode::UNPROCESSABLE_ENTITY,
    };
    (code, Json(report)).into_response()
}

/// `GET /admin/status`: degraded components, supervised tasks, history
/// mode and integrity, notify worker state. `ok` is false when anything
/// is degraded.
async fn status(State(st): State<AdminState>) -> ApiResult {
    let history = st.history.status();
    let disabled: Vec<Value> = st
        .history
        .store()
        .targets()
        .into_iter()
        .filter_map(|t| {
            t.disabled_reason
                .map(|r| json!({ "target_id": t.id, "reason": r }))
        })
        .collect();
    let notify = st.notifier.as_ref().map(|n| {
        json!({
            "stats": n.stats(),
            "circuits": n.circuits(),
            "disabled_targets": disabled,
        })
    });
    // A halt is an operator's decision, not a fault: `ok` stays true,
    // except for a fail-safe halt (an unreadable halt record) or a halt
    // record that cannot be written (lost on a restart).
    let halt = st.halts.as_ref().map(|h| h.stats());
    let halt_fault = halt
        .as_ref()
        .is_some_and(|s| s.failsafe || s.persistence == shield_block::halt::Persistence::Failed);
    let mut doc = st.with_sources(json!({
        "ok": history.ok && !halt_fault,
        "history": history,
        "notify": notify,
        "halt": halt.as_ref().map(halts::stats_json),
    }));
    if AdminState::components_degraded(&doc) {
        doc["ok"] = json!(false);
    }
    Ok(Json(doc))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(i: usize) -> Option<IpAddr> {
        Some(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i as u32)))
    }

    /// Fills the table with `AUTH_MAX_CLIENTS` clients, one failure each
    /// at `at` (10.0.0.0, 10.0.0.1, ...).
    fn fill(t: &AuthThrottle, at: Instant) {
        for i in 0..AUTH_MAX_CLIENTS {
            assert_eq!(t.failure_at(v4(i), at), AuthFailure::Counted);
        }
        assert_eq!(t.lock().table.entries.len(), AUTH_MAX_CLIENTS);
    }

    /// Fails for `peer` until it is locked out (at most
    /// `AUTH_MAX_FAILURES` times); the lockout.
    fn lock_out(t: &AuthThrottle, peer: Option<IpAddr>, at: Instant) -> Duration {
        for _ in 0..AUTH_MAX_FAILURES {
            match t.failure_at(peer, at) {
                AuthFailure::Counted => {}
                AuthFailure::LockedOut(d) => return d,
                other => panic!("{peer:?} has no entry of its own: {other:?}"),
            }
        }
        panic!("{peer:?} was not locked out")
    }

    #[test]
    fn urls_are_redacted_to_scheme_and_host() {
        assert_eq!(
            redact_url("https://hooks.slack.com/services/T0/B0/XYZ"),
            "https://hooks.slack.com/..."
        );
        assert_eq!(
            redact_url("https://u:p@hook.example:8443?token=s"),
            "https://hook.example:8443/..."
        );
        assert_eq!(redact_url("http://10.0.0.5/"), "http://10.0.0.5");
        assert_eq!(redact_url("http://10.0.0.5"), "http://10.0.0.5");
        assert_eq!(redact_url("garbage"), "...");
    }

    #[test]
    fn mapped_networks_match_ipv4_peers() {
        let n = |s: &str| canonical_net(s.parse().unwrap()).trunc();
        assert_eq!(
            n("::ffff:10.0.0.0/104"),
            "10.0.0.0/8".parse::<IpNet>().unwrap()
        );
        assert_eq!(
            n("2001:db8::/32"),
            "2001:db8::/32".parse::<IpNet>().unwrap()
        );
        let nets = vec![n("::ffff:192.0.2.0/120"), n("2001:db8::/32")];
        assert!(ip_allowed(&nets, "192.0.2.7".parse().ok()));
        assert!(ip_allowed(&nets, "::ffff:192.0.2.7".parse().ok()));
        assert!(ip_allowed(&nets, "2001:db8::1".parse().ok()));
        assert!(!ip_allowed(&nets, "198.51.100.1".parse().ok()));
        assert!(!ip_allowed(&nets, None), "unknown peer: fail closed");
    }

    #[test]
    fn clients_are_ipv4_addresses_and_ipv6_64s() {
        let c = |s: &str| auth_client(s.parse().unwrap()).to_string();
        assert_eq!(c("192.0.2.10"), "192.0.2.10");
        assert_eq!(c("::ffff:192.0.2.10"), "192.0.2.10");
        assert_eq!(c("127.3.4.5"), "127.0.0.1");
        assert_eq!(c("::ffff:127.0.0.9"), "127.0.0.1");
        assert_eq!(c("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::");
        assert_eq!(c("2001:db8:1:2::"), "2001:db8:1:2::");
        assert_eq!(c("::1"), "::");
        assert_eq!(c("fe80::1"), "fe80::");
        assert_eq!(
            auth_client_label(Some(auth_client("2001:db8::7".parse().unwrap()))),
            "2001:db8::/64"
        );
        assert_eq!(
            auth_client_label(Some(auth_client("127.0.0.2".parse().unwrap()))),
            "127.0.0.0/8"
        );
        assert_eq!(auth_client_label(None), "unknown");
    }

    #[test]
    fn lockout_escalates_and_ends() {
        let t = AuthThrottle::new();
        let t0 = Instant::now();
        let peer = "2001:db8::1".parse().ok();
        assert_eq!(lock_out(&t, peer, t0), AUTH_LOCKOUT);
        assert_eq!(
            t.blocked_at("2001:db8::2".parse().ok(), t0),
            Some(AUTH_LOCKOUT)
        );
        assert_eq!(t.blocked_at(peer, t0 + AUTH_LOCKOUT), None);
        // A repeat offender is locked out twice as long.
        assert_eq!(lock_out(&t, peer, t0 + AUTH_LOCKOUT), AUTH_LOCKOUT * 2);
        // Requests without ConnectInfo are one client of their own.
        assert_eq!(t.blocked_at(None, t0), None);
        assert_eq!(lock_out(&t, None, t0), AUTH_LOCKOUT);
        assert!(t.blocked_at(None, t0).is_some());
    }

    #[test]
    fn full_table_evicts_expired_entries() {
        let t = AuthThrottle::new();
        let t0 = Instant::now();
        fill(&t, t0);
        // One of them is locked out half-way through the window (so the
        // lockout lasts past the window).
        let locked = v4(7);
        lock_out(&t, locked, t0 + AUTH_WINDOW / 2);
        let new = "192.0.2.1".parse().ok();
        // Within the window every entry is live: the new client comes
        // under the shared entry.
        assert_eq!(t.failure_at(new, t0 + AUTH_WINDOW / 2), AuthFailure::Shared);
        // Once the window is over, expired entries are evicted and the new
        // client is counted (and can be locked out); the locked-out entry
        // is kept.
        let later = t0 + AUTH_WINDOW;
        assert_eq!(lock_out(&t, new, later), AUTH_LOCKOUT);
        assert!(t.blocked_at(new, later).is_some());
        assert!(t.blocked_at(locked, later).is_some());
        let g = t.lock();
        assert_eq!(
            g.table.entries.len(),
            2,
            "only the two live entries are kept"
        );
    }

    /// An IPv4 client and an IPv6 /64 in turn, never in the range of
    /// [`fill`], another one for every `i`.
    fn further(i: usize) -> Option<IpAddr> {
        Some(if i.is_multiple_of(2) {
            IpAddr::V4(Ipv4Addr::from(0xc612_0000 + i as u32))
        } else {
            let net = 0x2001_0db8_0000_0000 + i as u128;
            IpAddr::V6(Ipv6Addr::from((net << 64) | 1))
        })
    }

    /// Locks every client of a filled table out until `until` or later,
    /// by repeated lockouts from `t0` on; when the last one began.
    fn keep_table_live(t: &AuthThrottle, t0: Instant, until: Instant) -> Instant {
        let mut now = t0;
        loop {
            let mut lock = Duration::ZERO;
            for i in 0..AUTH_MAX_CLIENTS {
                lock = lock_out(t, v4(i), now);
            }
            if now + lock >= until {
                return now;
            }
            now += lock;
        }
    }

    #[test]
    fn further_clients_of_a_full_table_share_one_limit() {
        let t = AuthThrottle::new();
        let t0 = Instant::now();
        let s = Duration::from_secs;
        // Every entry stays live from `at` for 480 s.
        let at = keep_table_live(&t, t0, t0 + s(900));
        assert_eq!(at, t0 + s(420));
        for i in 1..AUTH_MAX_FAILURES as usize {
            assert_eq!(t.failure_at(further(i), at), AuthFailure::Shared);
            assert_eq!(t.blocked_at(further(i), at), None);
        }
        assert_eq!(
            t.failure_at(further(0), at),
            AuthFailure::SharedLockedOut(AUTH_LOCKOUT)
        );
        // Those that failed and those never seen are refused alike.
        for i in [0, 1, 2, 50, 51] {
            assert_eq!(t.blocked_at(further(i), at), Some(AUTH_LOCKOUT));
            assert_eq!(t.blocked_at(further(i), at + s(59)), Some(s(1)));
            assert_eq!(t.blocked_at(further(i), at + s(60)), None);
        }
        // A repeat is locked out twice as long.
        for (from, lock) in [(60, 120), (180, 240)] {
            for i in 1..AUTH_MAX_FAILURES as usize {
                assert_eq!(t.failure_at(further(i), at + s(from)), AuthFailure::Shared);
            }
            assert_eq!(
                t.failure_at(further(0), at + s(from)),
                AuthFailure::SharedLockedOut(s(lock))
            );
            assert_eq!(t.blocked_at(further(9), at + s(from)), Some(s(lock)));
        }
        // Tracked clients keep their own count.
        assert_eq!(t.blocked_at(v4(1), at + s(181)), Some(s(299)));
        // Once the table has room, a new client has an entry of its own,
        // whatever is left of the shared lockout.
        let room = at + s(480);
        for i in 0..AUTH_MAX_FAILURES as usize {
            t.lock().shared.fail(at + s(470) + s(i as u64));
        }
        assert!(t.lock().shared.locked_for(room).is_some());
        assert_eq!(t.blocked_at(further(3), room), None);
        assert_eq!(t.failure_at(further(3), room), AuthFailure::Counted);
        assert_eq!(t.lock().table.entries.len(), 1);
    }

    #[test]
    fn the_shared_limit_keeps_escalating_until_it_was_quiet() {
        let t0 = Instant::now();
        let s = Duration::from_secs;
        let run = |pause: Duration| {
            let t = AuthThrottle::new();
            let shared_lock = |at: Instant| {
                // A table that filled again just before `at`.
                for i in 0..AUTH_MAX_CLIENTS {
                    t.failure_at(v4(i), at);
                }
                (0..AUTH_MAX_FAILURES as usize)
                    .map(|i| t.failure_at(further(i), at))
                    .last()
            };
            assert_eq!(
                shared_lock(t0),
                Some(AuthFailure::SharedLockedOut(AUTH_LOCKOUT))
            );
            shared_lock(t0 + AUTH_LOCKOUT + pause)
        };
        // Evicting table entries in between does not reset it.
        assert_eq!(
            run(AUTH_MAX_LOCKOUT - s(1)),
            Some(AuthFailure::SharedLockedOut(AUTH_LOCKOUT * 2))
        );
        assert_eq!(
            run(AUTH_MAX_LOCKOUT),
            Some(AuthFailure::SharedLockedOut(AUTH_LOCKOUT))
        );
    }

    #[test]
    fn tokens_examined_beyond_the_table_do_not_grow_with_the_clients() {
        let t = AuthThrottle::new();
        let t0 = Instant::now();
        let at = keep_table_live(&t, t0, t0 + Duration::from_secs(900));
        // 480 s, a request of another client every 8 ms: a token is
        // examined when the client is not locked out.
        let mut examined = 0;
        for i in 0..60_000 {
            let now = at + Duration::from_millis(8 * i as u64);
            if t.blocked_at(further(i), now).is_none() {
                examined += 1;
                t.failure_at(further(i), now);
            }
        }
        // Lockouts of 60, 120, 240 and 480 s, ten failures before each.
        assert_eq!(examined, 4 * AUTH_MAX_FAILURES);
    }

    #[test]
    fn the_host_is_never_under_the_shared_limit() {
        let t = AuthThrottle::new();
        let t0 = Instant::now();
        fill(&t, t0);
        for i in 0..AUTH_MAX_FAILURES as usize {
            t.failure_at(further(i), t0);
        }
        assert!(t.blocked_at(further(0), t0).is_some());
        let host = ["127.0.0.1", "::1"].map(|p| Some(p.parse().unwrap()));
        for peer in [host[0], host[1], None] {
            assert_eq!(t.blocked_at(peer, t0), None);
        }
        // Throttled on its own, each client alone.
        assert_eq!(lock_out(&t, host[0], t0), AUTH_LOCKOUT);
        assert!(t.blocked_at("127.9.9.9".parse().ok(), t0).is_some());
        assert_eq!(t.blocked_at(host[1], t0), None);
        assert_eq!(lock_out(&t, host[1], t0), AUTH_LOCKOUT);
        assert_eq!(t.blocked_at(None, t0), None);
        assert_eq!(lock_out(&t, None, t0), AUTH_LOCKOUT);
        // Not held as a known client, and within the bound.
        t.authenticated_at(host[0], t0);
        t.authenticated_at(None, t0);
        let g = t.lock();
        assert!(g.known.seen.is_empty());
        assert_eq!(g.host.entries.len(), AUTH_HOST_CLIENTS);
        assert_eq!(g.table.entries.len(), AUTH_MAX_CLIENTS);
    }

    #[test]
    fn a_known_client_keeps_a_limit_of_its_own() {
        let t = AuthThrottle::new();
        let t0 = Instant::now();
        let (kim, lee) = ("192.0.2.1".parse().ok(), "2001:db8:1::1".parse().ok());
        t.authenticated_at(kim, t0);
        t.authenticated_at(lee, t0);
        fill(&t, t0);
        for i in 0..AUTH_MAX_FAILURES as usize {
            t.failure_at(further(i), t0);
        }
        let shared = t.blocked_at(further(0), t0);
        assert_eq!(shared, Some(AUTH_LOCKOUT));
        assert_eq!(t.blocked_at(kim, t0), None);
        // An IPv6 client is known by its /64.
        assert_eq!(t.blocked_at("2001:db8:1::2".parse().ok(), t0), None);
        // Its wrong tokens lock it alone, as long as any client.
        assert_eq!(lock_out(&t, kim, t0), AUTH_LOCKOUT);
        assert_eq!(t.blocked_at(kim, t0), Some(AUTH_LOCKOUT));
        assert_eq!(t.blocked_at(lee, t0), None);
        assert_eq!(t.blocked_at(further(0), t0), shared);
        // Authenticating again does not end a lockout.
        t.authenticated_at(kim, t0);
        assert_eq!(t.blocked_at(kim, t0), Some(AUTH_LOCKOUT));
        assert_eq!(lock_out(&t, kim, t0 + AUTH_LOCKOUT), AUTH_LOCKOUT * 2);
    }

    #[test]
    fn known_clients_are_forgotten_after_a_week_and_beyond_the_bound() {
        let t0 = Instant::now();
        let s = Duration::from_secs;
        let ip = |i: usize| auth_client(further(i).unwrap());
        let mut k = KnownClients::default();
        for i in 0..AUTH_MAX_KNOWN {
            k.remember(ip(i), t0 + s(i as u64));
        }
        // Client 0 authenticates again: client 1 is the oldest now.
        k.remember(ip(0), t0 + s(2_000));
        assert_eq!(k.seen.len(), AUTH_MAX_KNOWN);
        k.remember(ip(5_000), t0 + s(2_001));
        assert_eq!(k.seen.len(), AUTH_MAX_KNOWN);
        assert_eq!(k.order.len(), AUTH_MAX_KNOWN);
        let now = t0 + s(2_001);
        assert!(!k.contains(ip(1), now), "least recently authenticated");
        for i in [0, 2, 5_000] {
            assert!(k.contains(ip(i), now), "{i}");
        }
        // Seven days after the last time, not the first.
        let week = AUTH_KNOWN_FOR;
        assert!(k.contains(ip(0), t0 + s(1_999) + week));
        assert!(!k.contains(ip(0), t0 + s(2_000) + week));
        assert!(!k.contains(ip(1_023), t0 + s(1_023) + week));
        // Dropped from memory by the next one that authenticates.
        k.remember(ip(6_000), t0 + s(2_000) + week);
        assert_eq!(k.seen.len(), 2);
        assert_eq!(k.order.len(), 2);

        // Forgotten: under the shared limit like any further client, also
        // with an old failure entry.
        let t = AuthThrottle::new();
        let kim = "192.0.2.1".parse().ok();
        t.authenticated_at(kim, t0);
        assert_eq!(t.failure_at(kim, t0), AuthFailure::Counted);
        let later = t0 + week - s(1);
        fill(&t, later);
        for i in 0..AUTH_MAX_FAILURES as usize {
            t.failure_at(further(i), later);
        }
        assert_eq!(t.blocked_at(kim, later), None);
        assert_eq!(t.blocked_at(kim, later + s(1)), Some(s(59)));
    }

    #[test]
    fn one_credential_used_from_many_addresses_stays_bounded() {
        let t = AuthThrottle::new();
        let t0 = Instant::now();
        fill(&t, t0);
        // Every client authenticates, then fails until it is locked out.
        let mut examined = 0;
        for i in 0..20_000 {
            t.authenticated_at(further(i), t0);
            for _ in 0..AUTH_MAX_FAILURES {
                if t.blocked_at(further(i), t0).is_none() {
                    examined += 1;
                    t.failure_at(further(i), t0);
                }
            }
        }
        assert_eq!(examined, (AUTH_MAX_KNOWN as u32 + 1) * AUTH_MAX_FAILURES);
        // A client forgotten meanwhile is still locked out.
        assert!(!t.lock().known.contains(further(0).unwrap(), t0));
        assert!(t.blocked_at(further(0), t0).is_some());
    }

    #[test]
    fn the_structures_stay_within_their_bounds() {
        let t = AuthThrottle::new();
        let t0 = Instant::now();
        for i in 0..100_000 {
            // Over 200 s, so that entries also expire.
            let now = t0 + Duration::from_millis(2 * i as u64);
            if i % 10 == 0 {
                t.authenticated_at(further(i), now);
            }
            t.failure_at(further(i), now);
            let g = t.lock();
            assert!(g.table.entries.len() <= AUTH_MAX_CLIENTS);
            assert!(g.known_table.entries.len() <= AUTH_MAX_KNOWN);
            assert!(g.known.seen.len() <= AUTH_MAX_KNOWN);
            assert_eq!(g.known.order.len(), g.known.seen.len());
            assert!(g.host.entries.is_empty());
        }
        let g = t.lock();
        assert_eq!(g.table.entries.len(), AUTH_MAX_CLIENTS);
        assert_eq!(g.known.seen.len(), AUTH_MAX_KNOWN);
    }

    #[test]
    fn a_full_table_is_swept_only_when_an_entry_can_expire() {
        let t = AuthThrottle::new();
        let t0 = Instant::now();
        let s = Duration::from_secs;
        t.failure_at(v4(0), t0);
        for i in 1..AUTH_MAX_CLIENTS {
            t.failure_at(v4(i), t0 + s(30));
        }
        let new = "192.0.2.1".parse().ok();
        // The first sweep finds nothing to evict and remembers the
        // earliest expiry.
        assert_eq!(t.failure_at(new, t0 + s(30)), AuthFailure::Shared);
        assert_eq!(t.lock().table.next_expiry, t0 + AUTH_WINDOW);
        // The entry that expires first is locked out: its expiry moves
        // later, the bound stays (it is only a lower bound).
        assert_eq!(lock_out(&t, v4(0), t0 + s(10)), AUTH_LOCKOUT);
        assert_eq!(t.failure_at(new, t0 + s(59)), AuthFailure::Shared);
        assert_eq!(t.lock().table.next_expiry, t0 + AUTH_WINDOW);
        // At the bound the sweep runs, evicts nothing and moves the bound.
        assert_eq!(t.failure_at(new, t0 + s(60)), AuthFailure::Shared);
        assert_eq!(t.lock().table.next_expiry, t0 + s(10) + AUTH_LOCKOUT);
        // Once the lockout is over that entry is evicted.
        assert_eq!(t.failure_at(new, t0 + s(70)), AuthFailure::Counted);
        let g = t.lock();
        assert!(!g.table.entries.contains_key(&v4(0)));
        assert!(g.table.entries.contains_key(&new.map(auth_client)));
        assert_eq!(g.table.entries.len(), AUTH_MAX_CLIENTS);
    }

    fn at(secs: i64) -> UtcDateTime {
        datetime::from_unix_millis(secs * 1000).unwrap()
    }

    #[test]
    fn mfa_sessions_are_bounded() {
        let mut t = MfaTable::default();
        let len = SignedDuration::minutes(60);
        let b = [7u8; 32];
        let ip = |i: usize| IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i as u32));
        for i in 0..MFA_MAX_SESSIONS {
            t.open("kim", ip(i), b, at(1_000 + i as i64), len);
        }
        assert_eq!(t.sessions.len(), MFA_MAX_SESSIONS);
        // Full of live sessions: the oldest goes.
        t.open("kim", ip(5000), b, at(2_100), len);
        assert_eq!(t.sessions.len(), MFA_MAX_SESSIONS);
        assert!(t.session("kim", ip(0), &b, at(2_100), len, false).is_none());
        assert!(t.session("kim", ip(1), &b, at(2_100), len, false).is_some());
        // Renewing an existing session does not evict another one.
        t.open("kim", ip(1), b, at(2_101), len);
        assert_eq!(t.sessions.len(), MFA_MAX_SESSIONS);
        // Later, expired sessions are swept first.
        t.open("kim", ip(6000), b, at(1_000 + 3_600 + 600), len);
        assert!(t.sessions.len() < MFA_MAX_SESSIONS, "{}", t.sessions.len());
        // Another binding (token or secret replaced) or a clock jump back
        // ends a session.
        t.open("kim", ip(7000), b, at(5_000), len);
        assert!(t
            .session("kim", ip(7000), &[8u8; 32], at(5_001), len, false)
            .is_none());
        t.open("kim", ip(7001), b, at(5_000), len);
        assert!(t
            .session("kim", ip(7001), &b, at(4_999), len, false)
            .is_none());
        assert!(t
            .session("kim", ip(7001), &b, at(5_000), len, false)
            .is_none());
    }

    #[test]
    fn single_session_keeps_only_the_newest_session_of_a_token() {
        let mut t = MfaTable::default();
        let len = SignedDuration::minutes(60);
        let b = [7u8; 32];
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let c: IpAddr = "192.0.2.2".parse().unwrap();
        t.open("kim", a, b, at(1_000), len);
        t.open("kim", c, b, at(1_010), len);
        t.open("lee", a, b, at(1_020), len);
        // Off: both places keep their sessions.
        assert!(t.session("kim", a, &b, at(1_100), len, false).is_some());
        assert!(t.session("kim", c, &b, at(1_100), len, false).is_some());
        // On (e.g. turned on by a reload): the older session is dropped,
        // the newer one and other tokens' sessions stay.
        assert!(t.session("kim", a, &b, at(1_100), len, true).is_none());
        assert!(!t.sessions.contains_key(&("kim".to_string(), a)));
        assert!(t.session("kim", c, &b, at(1_100), len, true).is_some());
        assert!(t.session("lee", a, &b, at(1_100), len, true).is_some());
        // A newer session of another binding (old token or secret), or one
        // that is not live (from after a clock jump back), does not
        // supersede a live one; a live newer one does.
        t.open("kim", a, [9u8; 32], at(1_200), len);
        assert!(t.session("kim", c, &b, at(1_201), len, true).is_some());
        t.open("kim", a, b, at(5_000), len);
        assert!(t.session("kim", c, &b, at(1_202), len, true).is_some());
        t.open("kim", a, b, at(1_300), len);
        assert!(t.session("kim", c, &b, at(1_301), len, true).is_none());
        // Ending: one address, all others, all.
        let mut t = MfaTable::default();
        for (ip, at_s) in [(a, 1_000), (c, 1_001)] {
            t.open("kim", ip, b, at(at_s), len);
        }
        t.open("lee", c, b, at(1_002), len);
        assert_eq!(t.end_others("kim", Some(a)), vec![c]);
        assert!(t.session("kim", a, &b, at(1_003), len, true).is_some());
        assert!(t.session("lee", c, &b, at(1_003), len, true).is_some());
        assert!(t.end("kim", a));
        assert!(!t.end("kim", a), "already ended");
        t.open("kim", a, b, at(1_004), len);
        t.open("kim", c, b, at(1_005), len);
        assert_eq!(t.end_others("kim", None), vec![a, c]);
        assert_eq!(t.sessions.len(), 1, "lee's session stays");
    }

    #[test]
    fn last_access_is_per_id_and_bounded() {
        let mut t = LastAccessTable::default();
        let acc = |s: i64, ip: &str| Access {
            ts: at(s),
            peer: ip.parse().ok(),
        };
        assert_eq!(t.record("kim", acc(1, "192.0.2.1")), None);
        assert_eq!(t.record("lee", acc(2, "192.0.2.9")), None);
        assert_eq!(
            t.record("kim", acc(3, "192.0.2.2")),
            Some(acc(1, "192.0.2.1"))
        );
        assert_eq!(t.record("kim", acc(4, "x")), Some(acc(3, "192.0.2.2")));
        assert_eq!(t.record("kim", acc(5, "192.0.2.3")), Some(acc(4, "x")));
        // Full: the id updated longest ago goes ("lee", then the oldest
        // fillers), "kim" stays.
        for i in 0..LAST_ACCESS_MAX_IDS {
            if i == 10 {
                t.record("kim", acc(6, "192.0.2.4"));
            }
            t.record(&format!("t{i}"), acc(10, "192.0.2.5"));
        }
        assert_eq!(t.entries.len(), LAST_ACCESS_MAX_IDS);
        assert!(!t.entries.contains_key("lee"));
        assert!(!t.entries.contains_key("t0"));
        assert_eq!(
            t.record("kim", acc(7, "192.0.2.6")),
            Some(acc(6, "192.0.2.4"))
        );
        assert_eq!(t.record("lee", acc(8, "192.0.2.9")), None, "dropped: none");
    }

    #[test]
    fn wrong_codes_lock_a_token_escalate_and_are_bounded() {
        let mut t = MfaTable::default();
        let secs = SignedDuration::seconds;
        for i in 0..OTP_TOKEN_MAX_FAILURES - 1 {
            assert_eq!(t.code_failed("kim", at(1_000 + i64::from(i))), None);
        }
        assert_eq!(t.code_failed("kim", at(1_020)), Some(secs(60)));
        assert_eq!(t.code_lock("kim", at(1_020)), Some(secs(60)));
        assert_eq!(t.code_lock("kim", at(1_079)), Some(secs(1)));
        assert_eq!(t.code_lock("kim", at(1_080)), None);
        assert_eq!(t.code_lock("lee", at(1_020)), None, "per token");
        // Failures spread over more than the window do not lock.
        let mut u = MfaTable::default();
        for i in 0..3 * OTP_TOKEN_MAX_FAILURES {
            assert_eq!(u.code_failed("kim", at(1_000 + 7 * i64::from(i))), None);
        }
        // A repeat is locked out twice as long, up to the maximum.
        for _ in 0..OTP_TOKEN_MAX_FAILURES - 1 {
            t.code_failed("kim", at(1_100));
        }
        assert_eq!(t.code_failed("kim", at(1_100)), Some(secs(120)));
        // A clock set back keeps the lock.
        assert!(t.code_lock("kim", at(1_050)).is_some());
        let mut last = None;
        for round in 0..6 {
            let now = at(2_000 + round * 1_000);
            for _ in 0..OTP_TOKEN_MAX_FAILURES {
                last = t.code_failed("kim", now);
            }
        }
        assert_eq!(last, Some(secs(900)));
        // Bounded: entries that are over go when the table is full.
        let mut b = MfaTable::default();
        for i in 0..OTP_TOKEN_PRUNE_AT {
            b.code_failed(&format!("t{i}"), at(1_000));
        }
        assert_eq!(b.code_failures.len(), OTP_TOKEN_PRUNE_AT);
        b.code_failed("new", at(1_030));
        assert_eq!(b.code_failures.len(), OTP_TOKEN_PRUNE_AT + 1, "all live");
        b.code_failed("newer", at(2_000));
        assert_eq!(b.code_failures.len(), 1);
    }

    #[test]
    fn replay_entries_are_pruned_only_when_they_no_longer_matter() {
        let mut t = MfaTable::default();
        assert!(t.accept("kim", 100, 100));
        assert!(!t.accept("kim", 100, 100));
        assert!(!t.accept("kim", 99, 100));
        assert!(t.accept("kim", 101, 101));
        for i in 0..MFA_REPLAY_PRUNE_AT {
            assert!(t.accept(&format!("t{i}"), 10, 10));
        }
        // Pruned at step 1000: every entry older than the window goes,
        // a live one would stay.
        assert!(t.accept("lee", 1_000, 1_000));
        assert_eq!(t.last_step.len(), 1);
        assert!(!t.accept("lee", 999, 1_000));
    }
}
