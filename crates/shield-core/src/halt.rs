//! Kill switch (halt), the read side.
//!
//! An operator, or the circuit breaker, can halt the whole service or one
//! principal (API key, verified user, client address). A halt has a scope:
//! [`HaltScope::All`] refuses every API request, [`HaltScope::Agents`]
//! only agent traffic: requests that declare tools, carry tool calls or
//! tool results, or use built-in tools, and every egress connection.
//!
//! The halt state itself (engage, release, expiry, persistence, cluster
//! replication) lives in `shield-block` (`HaltBoard`). This module holds
//! the part the proxy and the egress guard ask on every request and
//! connection; neither depends on the block list crate.
//!
//! [`HaltSwitch::check`] must cost next to nothing: it runs for every
//! request, usually with nothing halted. [`HaltSwitch::generation`] and
//! [`HaltSwitch::observe`] let work already in flight (queued requests,
//! streaming responses, egress tunnels) notice a new halt at once instead
//! of at its next request.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{Principal, Source};

/// What a halt stops.
///
/// Ordered by strictness: [`HaltScope::All`] covers everything
/// [`HaltScope::Agents`] covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaltScope {
    /// Agent traffic only: requests that declare tools, carry tool calls
    /// or tool results, or use built-in tools, and egress connections.
    /// Plain chat goes on.
    Agents,
    /// Every API request.
    All,
}

impl HaltScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agents => "agents",
            Self::All => "all",
        }
    }

    /// Whether a request is stopped by a halt of this scope (`agentic`:
    /// the request is agent traffic, see the type docs).
    pub fn stops(self, agentic: bool) -> bool {
        matches!(self, Self::All) || agentic
    }
}

impl fmt::Display for HaltScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HaltScope {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "all" => Ok(Self::All),
            "agents" => Ok(Self::Agents),
            _ => Err(format!("invalid halt scope {s:?} (expected all or agents)")),
        }
    }
}

/// What a halt applies to: the whole service or one principal, named like
/// a block target (`key:<id>`, `user:<id>`, `ip:<address>`). An
/// organisation that signs in through single sign-on is served under its
/// policy key, so halting that key halts the organisation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HaltTarget {
    /// Every client.
    Global,
    Principal(Principal),
}

impl HaltTarget {
    /// The name used in the API, the CLI and the files: `global`.
    pub const GLOBAL: &'static str = "global";

    pub fn is_global(&self) -> bool {
        matches!(self, Self::Global)
    }

    pub fn principal(&self) -> Option<&Principal> {
        match self {
            Self::Global => None,
            Self::Principal(p) => Some(p),
        }
    }
}

impl fmt::Display for HaltTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Global => f.write_str(Self::GLOBAL),
            Self::Principal(p) => p.fmt(f),
        }
    }
}

impl FromStr for HaltTarget {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == Self::GLOBAL {
            return Ok(Self::Global);
        }
        s.parse::<Principal>().map(Self::Principal).map_err(|_| {
            format!(
                "invalid halt target {s:?} (expected global, key:<id>, user:<id> or ip:<address>)"
            )
        })
    }
}

impl Serialize for HaltTarget {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for HaltTarget {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// The identity a request or an egress connection is checked with. An
/// empty subject (no address, key or user) matches only a global halt.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HaltSubject<'a> {
    pub ip: Option<IpAddr>,
    pub key_id: Option<&'a str>,
    pub user_id: Option<&'a str>,
}

impl<'a> HaltSubject<'a> {
    /// A request's identity: client address, key and verified user.
    pub fn of(source: &'a Source) -> Self {
        Self {
            ip: Some(source.client_ip),
            key_id: source.key_id.as_deref().filter(|k| !k.is_empty()),
            user_id: source.user_id.as_deref().filter(|u| !u.is_empty()),
        }
    }
}

/// The halt that stops a request: the strictest one that applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaltHit {
    pub target: HaltTarget,
    pub scope: HaltScope,
}

/// An automatic halt one of Shield's own limits asks for (the autonomy
/// budget of the proxy): it never replaces a stricter or longer halt of
/// the same principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoHalt {
    pub principal: Principal,
    pub scope: HaltScope,
    /// `None`: until an operator releases it.
    pub duration: Option<std::time::Duration>,
    /// Who engaged it, as the halt list shows it (e.g. `autonomy_budget`).
    pub actor: String,
    /// Why, for the operator (shortened to what a halt note holds).
    pub note: String,
}

/// Told after every change of the halt state (and after a block was
/// applied, see [`HaltSwitch::generation`]). Runs on the thread that made
/// the change: it must not block. Returns `false` once its owner is gone;
/// it is then dropped.
pub type HaltObserver = Arc<dyn Fn() -> bool + Send + Sync>;

/// The kill switch as the proxy and the egress guard see it.
pub trait HaltSwitch: Send + Sync {
    /// The halt that stops a request or connection of `who`, if any.
    /// `agentic`: the request is agent traffic (see [`HaltScope::Agents`]).
    /// Lock-free; with nothing halted, one atomic load.
    fn check(&self, who: &HaltSubject<'_>, agentic: bool) -> Option<HaltHit>;

    /// Changes whenever the halt state changes, and when a block was
    /// applied (so that work in flight checks its block too). Work in
    /// flight compares it with the value it last saw.
    fn generation(&self) -> u64;

    /// Registers an observer called after every change (see
    /// [`HaltObserver`]).
    fn observe(&self, observer: HaltObserver);

    /// A request or connection was refused (or ended) by `hit`: counted
    /// for the metrics.
    fn refused(&self, _hit: &HaltHit) {}

    /// Engages `req`. Blocking (the halt state is written to disk): call
    /// it off the async worker threads. Returns whether the halt state
    /// changed; without a kill switch nothing is halted.
    fn engage_auto(&self, _req: AutoHalt) -> bool {
        false
    }

    /// The halt that stops an egress connection that presents no egress
    /// token of a request in flight, beyond what [`Self::check`] finds for
    /// the request it is attributed to: only principal halts reach the
    /// connections of their principal by name (`egress.binding: token`),
    /// so with `halt.egress_without_token: refuse` every such connection
    /// is stopped while any principal halt is in effect. `None` otherwise.
    fn egress_without_token(&self) -> Option<HaltHit> {
        None
    }
}

/// No kill switch: nothing is ever halted.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoHalt;

impl HaltSwitch for NoHalt {
    fn check(&self, _who: &HaltSubject<'_>, _agentic: bool) -> Option<HaltHit> {
        None
    }

    fn generation(&self) -> u64 {
        0
    }

    fn observe(&self, _observer: HaltObserver) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_order_and_coverage() {
        assert!(HaltScope::All > HaltScope::Agents);
        assert!(HaltScope::All.stops(false));
        assert!(HaltScope::All.stops(true));
        assert!(!HaltScope::Agents.stops(false));
        assert!(HaltScope::Agents.stops(true));
        assert_eq!("agents".parse::<HaltScope>(), Ok(HaltScope::Agents));
        assert!("everything".parse::<HaltScope>().is_err());
    }

    #[test]
    fn targets_round_trip() {
        for t in [
            "global",
            "key:team-a",
            "user:kim",
            "ip:192.0.2.7",
            "ip:2001:db8::1",
        ] {
            let parsed: HaltTarget = t.parse().unwrap();
            assert_eq!(parsed.to_string(), t);
            let json = serde_json::to_string(&parsed).unwrap();
            assert_eq!(serde_json::from_str::<HaltTarget>(&json).unwrap(), parsed);
        }
        assert!("key:".parse::<HaltTarget>().is_err());
        assert!("everyone".parse::<HaltTarget>().is_err());
        assert!(HaltTarget::Global.is_global());
    }

    #[test]
    fn subject_of_source_skips_empty_ids() {
        let mut s = Source::from_peer("192.0.2.1".parse().unwrap());
        s.key_id = Some(String::new());
        s.user_id = Some("kim".into());
        let who = HaltSubject::of(&s);
        assert_eq!(who.key_id, None);
        assert_eq!(who.user_id, Some("kim"));
        assert_eq!(who.ip, Some("192.0.2.1".parse().unwrap()));
    }

    #[test]
    fn no_halt_never_halts() {
        let s = NoHalt;
        assert_eq!(s.check(&HaltSubject::default(), true), None);
        assert_eq!(s.generation(), 0);
        assert!(!s.engage_auto(AutoHalt {
            principal: Principal::Key("k".into()),
            scope: HaltScope::Agents,
            duration: None,
            actor: "test".into(),
            note: String::new(),
        }));
    }
}
