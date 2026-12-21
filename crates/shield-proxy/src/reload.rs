//! Configuration reload without a restart: per-request snapshots over
//! shared security state.
//!
//! # Design
//!
//! An [`AppState`] is an immutable snapshot: the configuration and
//! everything derived from it (authenticator, detectors, policy, DLP,
//! upstream client, tool policy, ...). A reload never changes a snapshot.
//! It builds a new one with [`AppState::reconfigured`] and publishes it
//! through a [`LiveState`], an `ArcSwap` that holds the current snapshot
//! together with its router.
//!
//! The API listener loads the current snapshot once per request, at the
//! point where the request enters (`server.rs`): one `ArcSwap::load` (a
//! few uncontended atomic operations, no lock, no allocation) and the same
//! router clone the listener always made. Everything below that point
//! keeps taking `&AppState` / `&Config` and is unchanged. A request, its
//! upstream call and its response stream hold their snapshot until they
//! finish, so in-flight requests and streams complete with the
//! configuration they started with while new requests use the new one.
//! An old snapshot is freed when its last request ends.
//!
//! Security state is not part of a snapshot. The block list (with strikes
//! and escalation levels), cumulative risk scores, rate-limit buckets,
//! token quotas, connection and in-flight counters, the concurrency
//! semaphore, tool definition pins, the Responses API store, the integrity
//! probe state, media inspection, the event gate and the inspection slots
//! live behind `Arc`s that
//! every snapshot shares, as do the history sink (and its outbox) and the
//! active request table of the registry ([`carry_registry`]). A reload
//! therefore never unblocks a client, forgets a strike, refills a bucket or
//! resets a quota.
//!
//! The risk tracker is split along the same line: its settings
//! (`inbound.risk`, the `inbound.thresholds` its contributions are derived
//! from) are part of the snapshot, next to the policy built from the same
//! thresholds, while its scores, trips and oracle fingerprints are shared
//! (`RiskTracker::reconfigured`). A request therefore sees the old policy
//! with the old risk settings or the new policy with the new ones, never a
//! mix. The block list, the notifier and the admin API take their new
//! settings outside the snapshot, at the same commit (see the binary's
//! reload controller).
//!
//! Rate limits are the one piece of state whose shape depends on reloadable
//! settings. When `inbound.rate_limit` changes, new limiters with the new
//! rates are created and, for one refill period, both the old and the new
//! limiters are checked (the stricter wins): a reload cannot hand out a
//! fresh burst, and by the time the old limiters are dropped the new ones
//! have seen a full refill period of traffic (see [`Limits`]).
//!
//! Which keys a reload applies, and which wait for a restart, is decided
//! by `shield_config::reload::plan`; restart-required keys keep their
//! running value in the new snapshot, so a snapshot is always a coherent
//! configuration.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use axum::Router;
use shield_config::reload::{ReloadOutcome, ReloadReport};
use shield_config::RateLimitConfig;
use shield_core::{
    Action, Category, EventKind, Finding, Registry, SecurityEvent, Severity, Source, Stage,
};
use tokio::sync::Semaphore;

use crate::origin::BrowserGuard;
use crate::ratelimit::RateLimits;
use crate::state::AppState;

/// The current [`AppState`] snapshot of a running API listener (see the
/// module docs). Cheap to clone; clones share the snapshot.
#[derive(Clone)]
pub struct LiveState {
    current: Arc<ArcSwap<Snapshot>>,
}

/// A state and the router that serves it (with the compiled browser
/// policy of its configuration).
struct Snapshot {
    state: AppState,
    router: Router,
}

impl Snapshot {
    fn new(state: AppState) -> Self {
        // Browser origin / Host policy (D106), compiled once per snapshot
        // (it reads the host name and the TLS certificate).
        let browser = Arc::new(BrowserGuard::from_config(state.config()));
        let router = state.router().layer(axum::Extension(browser));
        Self { state, router }
    }
}

impl LiveState {
    pub fn new(state: AppState) -> Self {
        Self {
            current: Arc::new(ArcSwap::from_pointee(Snapshot::new(state))),
        }
    }

    /// The current snapshot.
    pub fn state(&self) -> AppState {
        self.current.load().state.clone()
    }

    /// The router of the current snapshot (per request).
    pub(crate) fn router(&self) -> Router {
        self.current.load().router.clone()
    }

    /// Publishes `state`: requests that start from now on use it; requests
    /// in flight keep the snapshot they started with.
    pub fn install(&self, state: AppState) {
        self.install_prepared(Self::prepare(state));
    }

    /// Builds the router of `state` (compiles its browser policy, reads the
    /// TLS certificate names): the blocking part of [`Self::install`], for
    /// a caller that prepares a reload off the async runtime.
    pub fn prepare(state: AppState) -> PreparedSnapshot {
        PreparedSnapshot(Arc::new(Snapshot::new(state)))
    }

    /// Publishes a prepared snapshot (one atomic swap; cannot fail). The
    /// number of inspection slots, shared by the snapshots, changes here,
    /// so a reload that is given up before leaves it alone.
    pub fn install_prepared(&self, snapshot: PreparedSnapshot) {
        snapshot.0.state.apply_inspect_concurrency();
        self.current.store(snapshot.0);
    }
}

/// A snapshot ready for [`LiveState::install_prepared`].
pub struct PreparedSnapshot(Arc<Snapshot>);

/// A fresh registry (detectors, policy, prompt inspectors, response
/// inspectors and moderators built from the new configuration) that keeps
/// the block list, the event sinks (history outbox first), the access
/// record receivers, the active request table and the kill switch of
/// `old`.
pub fn carry_registry(old: &Registry, fresh: Registry) -> Registry {
    Registry {
        blocklist: old.blocklist.clone(),
        sinks: old.sinks.clone(),
        recorders: old.recorders.clone(),
        active_requests: old.active_requests.clone(),
        halts: old.halts.clone(),
        ..fresh
    }
}

/// Records a reload as a `system.config_reload` event (history, then the
/// other sinks): outcome, trigger and the names of the changed keys,
/// never their values. A rejected reload carries a redacted error text.
pub async fn announce_reload(registry: &Registry, report: &ReloadReport) {
    let (rule, severity, action) = match report.outcome {
        ReloadOutcome::Applied => ("config_reload.applied", Severity::Info, Action::Allow),
        ReloadOutcome::Rejected => (
            "config_reload.rejected",
            Severity::Medium,
            Action::AllowWithAlert,
        ),
    };
    let mut evidence = Vec::new();
    if !report.applied.is_empty() {
        evidence.push(format!("applied: {}", report.applied.join(", ")));
    }
    if !report.restart_required.is_empty() {
        evidence.push(format!(
            "restart required: {}",
            report.restart_required.join(", ")
        ));
    }
    if let Some(e) = &report.error {
        evidence.push(format!("error: {}", redact_values(e)));
    }
    let finding = Finding::deterministic(
        "config_reload",
        rule,
        Category::Other("config_reload".into()),
    )
    .with_stage(Stage::Transport)
    .with_evidence(clip(&evidence.join("; "), 900));
    let mut reason = report.summary();
    if let Some(e) = &report.error {
        reason.push_str(": ");
        reason.push_str(&redact_values(e));
    }
    let ev = SecurityEvent::new(
        EventKind::ConfigReload,
        Source::from_peer(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
        Stage::Transport,
        action,
    )
    .with_severity(severity)
    .with_findings(vec![finding])
    .with_reason(clip(&reason, 1000));
    registry.publish(&ev).await;
}

/// `s` without the values a configuration error may quote (`"..."`,
/// `'...'`, and the text after `got`), so that a webhook or the history
/// never carries a secret that ended up in a parse or validation message.
pub fn redact_values(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' || c == '\'' || c == '`' {
            // Skip to the matching quote (or the end of the line). A value
            // quoted with `{:?}` escapes its own quotes (`\"`): an escaped
            // character never ends the value.
            let mut closed = false;
            while let Some(n) = chars.next() {
                if n == '\\' {
                    if chars.next_if(|&e| e != '\n').is_some() {
                        continue;
                    }
                    break;
                }
                if n == c {
                    closed = true;
                    break;
                }
                if n == '\n' {
                    break;
                }
            }
            out.push(c);
            out.push('…');
            if closed {
                out.push(c);
            }
            continue;
        }
        out.push(c);
    }
    out
}

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut t: String = s.chars().take(max).collect();
    t.push('…');
    t
}

// ------------------------------------------------------------ rate limits

/// Longest time a previous set of limiters stays enforced after a change.
const MAX_TRANSITION: Duration = Duration::from_secs(3600);
/// Most previous limiter sets kept (rate limits changed again and again
/// within one refill period): the oldest is dropped beyond this.
const MAX_PREVIOUS: usize = 4;

/// The rate limiters of a snapshot (`inbound.rate_limit`), with the same
/// checks as [`RateLimits`].
///
/// A reload that leaves `inbound.rate_limit` unchanged shares the limiters
/// (and so every bucket) with the previous snapshot. A reload that changes
/// it creates limiters with the new rates and keeps the previous ones
/// enforced until `max(old refill, new refill)` has passed (the time a
/// bucket needs to go from empty to full, `burst / rate`, at least a
/// minute, at most an hour): a request must pass both. Admitted requests
/// are counted in both, so when the old limiters are dropped the new ones
/// reflect a full refill period of traffic and nobody got a fresh burst out
/// of the change. Only while such a transition runs does a check cost more
/// than a plain [`RateLimits`] check.
#[derive(Clone)]
pub(crate) struct Limits {
    current: Arc<RateLimits>,
    previous: Option<Arc<Previous>>,
    /// Owner of the request-body memory budget
    /// (`inbound.max_buffered_request_mb`, restart-required): the first
    /// limiters, so a reload never creates a second budget.
    budget: Arc<RateLimits>,
    /// Usage shared with the cluster's peers (`cluster.share`); every set
    /// of limiters reports to it while it is the current one.
    share: Option<Arc<crate::share::Share>>,
}

struct Previous {
    limits: Limits,
    until: Instant,
}

impl Limits {
    #[cfg(test)]
    pub(crate) fn new(cfg: &RateLimitConfig) -> Self {
        Self::with_share(cfg, None)
    }

    /// Limiters that report their usage to `share` (`cluster.share`).
    pub(crate) fn with_share(
        cfg: &RateLimitConfig,
        share: Option<Arc<crate::share::Share>>,
    ) -> Self {
        let current = Arc::new(RateLimits::with_share(cfg, share.clone()));
        Self {
            budget: current.clone(),
            current,
            previous: None,
            share,
        }
    }

    /// Adds a peer's usage to the current limiters (the previous ones of
    /// a transition end soon and only ever see this instance's requests).
    pub(crate) fn charge(
        &self,
        r: &crate::share::SharedRate,
        now: Instant,
        instances: usize,
        max_keys: usize,
    ) -> Option<crate::ratelimit::Charged> {
        self.current.charge(r, now, instances, max_keys)
    }

    /// The limiters for a snapshot whose rate limits are `new` (this one's
    /// are `old`): shared when unchanged, else a transition (see above).
    pub(crate) fn reconfigured(&self, old: &RateLimitConfig, new: &RateLimitConfig) -> Self {
        if same(old, new) {
            return self.clone();
        }
        let now = Instant::now();
        let until = now + refill_time(old).max(refill_time(new));
        // The new limiters report from now on; the old ones only enforce.
        self.current.stop_reporting();
        Self {
            current: Arc::new(RateLimits::with_share(new, self.share.clone())),
            previous: Some(Arc::new(Previous {
                limits: self.pruned(now, MAX_PREVIOUS - 1),
                until,
            })),
            budget: self.budget.clone(),
            share: self.share.clone(),
        }
    }

    /// Previous limiter sets still in their transition (tests).
    #[cfg(test)]
    fn depth(&self, now: Instant) -> usize {
        match &self.previous {
            Some(p) if now < p.until => 1 + p.limits.depth(now),
            _ => 0,
        }
    }

    /// This set without expired previous sets, keeping at most `keep`.
    fn pruned(&self, now: Instant, keep: usize) -> Self {
        let previous = match &self.previous {
            Some(p) if keep > 0 && now < p.until => Some(Arc::new(Previous {
                limits: p.limits.pruned(now, keep - 1),
                until: p.until,
            })),
            _ => None,
        };
        Self {
            current: self.current.clone(),
            previous,
            budget: self.budget.clone(),
            share: self.share.clone(),
        }
    }

    #[inline]
    fn check(&self, f: &impl Fn(&RateLimits) -> Result<(), u64>) -> Result<(), u64> {
        if let Some(p) = &self.previous {
            if Instant::now() < p.until {
                p.limits.check(f)?;
            }
        }
        f(&self.current)
    }

    pub(crate) fn check_ip(&self, ip: &IpAddr) -> Result<(), u64> {
        self.check(&|l: &RateLimits| l.check_ip(ip))
    }

    pub(crate) fn check_ip_authenticated(&self, ip: &IpAddr) -> Result<(), u64> {
        self.check(&|l: &RateLimits| l.check_ip_authenticated(ip))
    }

    pub(crate) fn check_key(&self, key: &str) -> Result<(), u64> {
        self.check(&|l: &RateLimits| l.check_key(key))
    }

    #[allow(dead_code)]
    pub(crate) fn check_user(&self, key: Option<&str>, user: &str) -> Result<(), u64> {
        self.check(&|l: &RateLimits| l.check_user(key, user))
    }

    pub(crate) fn check_jwt_user(&self, key: &str, user: &str) -> Result<(), u64> {
        self.check(&|l: &RateLimits| l.check_jwt_user(key, user))
    }

    pub(crate) fn check_jwt_org(&self, key: &str) -> Result<(), u64> {
        self.check(&|l: &RateLimits| l.check_jwt_org(key))
    }

    /// See [`RateLimits::request_budget`].
    pub(crate) fn request_budget(&self, mb: u64) -> Option<Arc<Semaphore>> {
        self.budget.request_budget(mb)
    }

    pub(crate) fn housekeeping(&self) {
        self.current.housekeeping();
        if !Arc::ptr_eq(&self.budget, &self.current) {
            // The first limiters stay alive for the budget: keep them pruned.
            self.budget.housekeeping();
        }
        if let Some(p) = &self.previous {
            if Instant::now() < p.until {
                p.limits.housekeeping();
            }
        }
    }
}

fn same(a: &RateLimitConfig, b: &RateLimitConfig) -> bool {
    match (serde_json::to_value(a), serde_json::to_value(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Time a bucket of `cfg` needs to refill from empty (`burst` cells at
/// `rpm` per minute; mirrors the quotas of [`RateLimits::new`]), at least
/// a minute (the per-user and authenticated-IP buckets), at most
/// [`MAX_TRANSITION`].
fn refill_time(cfg: &RateLimitConfig) -> Duration {
    let full = |rpm: u32| {
        let rpm = rpm.max(1);
        let burst = cfg.burst.filter(|b| *b > 0).unwrap_or(rpm);
        Duration::from_secs_f64(f64::from(burst) * 60.0 / f64::from(rpm))
    };
    let mut t = Duration::from_secs(60)
        .max(full(cfg.per_ip_rpm))
        .max(full(cfg.per_key_rpm));
    if let Some(rpm) = cfg.jwt_org_rpm {
        t = t.max(full(rpm));
    }
    t.min(MAX_TRANSITION)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `{ k: v, ... }` (unquoted keys, numeric values) as a config.
    fn rl(flow: &str) -> RateLimitConfig {
        let json = flow
            .trim_matches(|c| c == '{' || c == '}' || c == ' ')
            .split(',')
            .filter(|kv| !kv.trim().is_empty())
            .map(|kv| {
                let (k, v) = kv.split_once(':').unwrap();
                format!("\"{}\": {}", k.trim(), v.trim())
            })
            .collect::<Vec<_>>()
            .join(", ");
        serde_json::from_str(&format!("{{{json}}}")).unwrap()
    }

    #[test]
    fn unchanged_limits_share_their_buckets() {
        let cfg = rl("{ per_key_rpm: 2 }");
        let a = Limits::new(&cfg);
        assert!(a.check_key("k").is_ok());
        assert!(a.check_key("k").is_ok());
        assert!(a.check_key("k").is_err());
        let b = a.reconfigured(&cfg, &cfg.clone());
        assert!(Arc::ptr_eq(&a.current, &b.current));
        assert!(b.check_key("k").is_err(), "same bucket");
    }

    /// A raised limit does not refill an exhausted bucket: the old one
    /// still applies during the transition; fresh keys get the new rate.
    #[test]
    fn changed_limits_keep_exhausted_buckets_until_refilled() {
        let old = rl("{ per_key_rpm: 2 }");
        let new = rl("{ per_key_rpm: 1000 }");
        let a = Limits::new(&old);
        assert!(a.check_key("k").is_ok());
        assert!(a.check_key("k").is_ok());
        assert!(a.check_key("k").is_err());
        let b = a.reconfigured(&old, &new);
        assert!(b.check_key("k").is_err(), "still limited after the reload");
        // Another key: limited by the old bucket size too (both apply).
        assert!(b.check_key("other").is_ok());
        assert!(b.check_key("other").is_ok());
        assert!(b.check_key("other").is_err());
        // A lowered limit applies at once.
        let c = Limits::new(&new);
        for _ in 0..5 {
            assert!(c.check_key("k").is_ok());
        }
        let d = c.reconfigured(&new, &old);
        assert!(d.check_key("k").is_ok());
        assert!(d.check_key("k").is_ok());
        assert!(d.check_key("k").is_err());
        // The request budget is never duplicated.
        assert!(Arc::ptr_eq(&a.budget, &b.budget));
    }

    #[test]
    fn transitions_are_bounded() {
        let mut l = Limits::new(&rl("{ per_key_rpm: 10 }"));
        let mut prev = rl("{ per_key_rpm: 10 }");
        for i in 0..20u32 {
            let next = rl(&format!("{{ per_key_rpm: {} }}", 11 + i));
            l = l.reconfigured(&prev, &next);
            prev = next;
        }
        assert_eq!(l.depth(Instant::now()), MAX_PREVIOUS);
        // Expired previous sets are dropped on the next change.
        let later = Instant::now() + MAX_TRANSITION + Duration::from_secs(1);
        assert_eq!(l.pruned(later, MAX_PREVIOUS).depth(later), 0);
    }

    #[test]
    fn refill_time_follows_burst_and_rate() {
        assert_eq!(refill_time(&rl("{}")), Duration::from_secs(60));
        assert_eq!(
            refill_time(&rl("{ per_ip_rpm: 10, burst: 50 }")),
            Duration::from_secs(300)
        );
        assert_eq!(
            refill_time(&rl("{ per_ip_rpm: 1, per_key_rpm: 1, burst: 100000 }")),
            MAX_TRANSITION
        );
    }

    #[test]
    fn redacts_quoted_values() {
        assert_eq!(
            redact_values("upstream.url must start with http:// (got \"ftp://u:pw@h\")"),
            "upstream.url must start with http:// (got \"…\")"
        );
        assert_eq!(
            redact_values("invalid type: string 'hunter2', expected a map"),
            "invalid type: string '…', expected a map"
        );
        assert_eq!(redact_values("unterminated \"abc"), "unterminated \"…");
        assert_eq!(redact_values("plain"), "plain");
    }

    /// A value quoted with `{:?}` escapes its own quote characters (`\"`):
    /// the escaped quote must not end the redaction, or the rest of the
    /// value (here a credential in a mistyped upstream URL, and a token in
    /// a broken `${...}` reference) reaches the history and the webhooks.
    #[test]
    fn redaction_survives_escaped_quotes_in_values() {
        // The configuration errors themselves no longer repeat such a
        // value (shield-config); what reaches the event has none either
        // way.
        for yaml in [
            "upstream: { url: 'ftp://ops:pa\"ss-SECRET-1@llm.internal' }\n",
            "upstream: { url: 'http://127.0.0.1:1', api_key: 'x\"SECRET-2${' }\n",
        ] {
            let err = shield_config::Config::from_yaml_str_with(yaml, |_| None)
                .unwrap_err()
                .to_string();
            assert!(!err.contains("SECRET"), "{err}");
            let red = redact_values(&err);
            assert!(!red.contains("SECRET"), "{red}");
        }
        // A message that does quote a value (a parser, another crate, a
        // later change) is still cut at the value's own closing quote.
        for msg in [
            r#"upstream.url: invalid URL "ftp://ops:pa\"ss-SECRET-1@llm.internal""#,
            r#"upstream.api_key: unterminated reference in "x\"SECRET-2${""#,
            "upstream.api_key: got x\"SECRET-3 instead",
        ] {
            let red = redact_values(msg);
            assert!(!red.contains("SECRET"), "{red}");
        }
        assert_eq!(
            redact_values(r#"got "a\"b\\" and 'c' end"#),
            "got \"…\" and '…' end"
        );
    }
}
