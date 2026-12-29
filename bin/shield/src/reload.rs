//! Configuration reload of the running proxy: SIGHUP, `POST /admin/reload`
//! and `shield reload` (which calls the admin API) all end up in
//! [`Controller::reload`].
//!
//! A reload:
//!
//! 1. re-reads the configuration file (and the files it references: TLS
//!    certificates and keys, JWT keys, the canary tokens file) and checks it
//!    exactly like a start would (`Config::load`, the pre-flight checks);
//! 2. plans it (`shield_config::reload::plan`): the reloadable keys are
//!    taken over, the others keep their running value and are reported as
//!    needing a restart;
//! 3. builds the new snapshot off the async runtime: detectors, policy,
//!    response DLP and the `AppState`, which shares every piece of security
//!    state with the running one (`AppState::reconfigured`; the risk
//!    tracker's settings are part of it, next to the policy built from the
//!    same `inbound.thresholds`), loads the new TLS certificates of the
//!    running listeners and checks the new admin tokens;
//! 4. only when all of that worked, swaps everything in (nothing can fail
//!    any more at that point): the snapshot, the certificates, the block
//!    list settings (`AutoBlock::reconfigure`), the notifier settings
//!    (`Notifier::reconfigure`), the circuit breaker
//!    (`Breaker::reconfigure`) and the admin tokens, `Host` names and
//!    networks (`AdminAccessHandle::install`), then stores the webhook
//!    targets (best effort, as at startup).
//!
//! The block list, the notifier and the admin API are shared by every
//! snapshot, so their new settings apply from the swap on to everything
//! they handle next, including events of requests that started before the
//! reload. None of them loses state: blocks, strikes, escalation history,
//! the webhook outbox, buckets and breakers survive (see `shield-block`
//! and `shield-notify`, "Reconfiguration"), and a request already
//! authenticated by the admin API finishes with the token it presented.
//!
//! Any failure in steps 1-3 rejects the reload as a whole: the running
//! configuration, snapshot and certificates stay as they were. A reload is
//! stricter than a start in one way: an optional part of a reloadable
//! component that would stop working (the canary check with an unreadable
//! tokens file) rejects the reload, because the running one still works;
//! at startup there is nothing to fall back to, so that part is disabled
//! instead.
//!
//! Reloads are serialised (one at a time); SIGHUPs that arrive while one
//! is waiting are folded into it. Every reload, applied or rejected, is
//! logged and recorded as a `system.config_reload` event.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use shield_config::reload::{ReloadOutcome, ReloadReport, ReloadStats};
use shield_config::Config;
use shield_core::{Detector, Registry, ResponseModerator, Severity};
use shield_proxy::reload::PreparedSnapshot;
use shield_proxy::tls::{CertSwap, PreparedCert};
use shield_proxy::{AppState, LiveState};

use crate::preflight::{MediaCheck, Preflight};

/// The outcome of a reload for systemd's status line (one line).
fn reload_outcome(r: &ReloadReport) -> String {
    match r.outcome {
        ReloadOutcome::Applied if r.restart_required.is_empty() => {
            format!("applied ({} setting(s) changed)", r.applied.len())
        }
        ReloadOutcome::Applied => format!(
            "applied ({} setting(s) changed; restart required for: {})",
            r.applied.len(),
            r.restart_required.join(", ")
        ),
        ReloadOutcome::Rejected => format!(
            "REJECTED, the running configuration stays: {}",
            r.error.as_deref().unwrap_or("see the log")
        ),
    }
}

/// Startup budget of the DNS checks of webhook targets, also used on reload.
const NOTIFY_VET_BUDGET: Duration = Duration::from_secs(3);

/// The guard model's detectors and moderators (`guard` is restart-required:
/// a reload keeps them, with their circuit breaker and verdict cache), and
/// the loaded in-process classifier model. `inbound.detectors.classifier`
/// is reloadable: a reload registers the classifier with its new settings
/// on the loaded model, or loads the model when the classifier is turned on
/// (a model that does not load rejects the reload). A loaded model stays
/// loaded until Shield restarts, also when a reload turns the classifier
/// off: the startup snapshot still holds it, and turning the classifier
/// back on then reuses it instead of loading a second copy.
#[derive(Clone, Default)]
pub struct GuardParts {
    pub detectors: Vec<Arc<dyn Detector>>,
    pub moderators: Vec<Arc<dyn ResponseModerator>>,
    pub classifier: Option<Arc<shield_guard::classifier::Engine>>,
}

/// What the running proxy was built from.
struct Running {
    /// The running configuration (restart-required keys as at startup).
    config: Arc<Config>,
    guard: GuardParts,
    /// Response DLP parts that are already off (e.g. the canary check with
    /// an unreadable file at startup): a reload may keep them off.
    dlp_degraded: Vec<&'static str>,
}

/// Runs reloads (see the module docs).
pub struct Controller {
    path: PathBuf,
    live: LiveState,
    running: tokio::sync::Mutex<Running>,
    api_tls: Option<CertSwap>,
    /// Set once the admin listener runs with TLS.
    admin_tls: OnceLock<CertSwap>,
    history: Arc<shield_history::HistorySink>,
    notifier: Option<shield_notify::Notifier>,
    /// The block list (its reloadable settings, `auto_block.*`).
    blocks: Option<Arc<shield_block::AutoBlock>>,
    /// The circuit breaker (`halt.auto`).
    breaker: Option<Arc<shield_block::breaker::Breaker>>,
    /// Set once the admin listener runs (its tokens and `Host` names are
    /// swapped by reloads from then on).
    admin_access: OnceLock<shield_admin::AdminAccessHandle>,
    /// Set once the admin API runs with single sign-on (`admin.jwt`): its
    /// revocation list and token age limit are replaced by reloads.
    admin_sso: OnceLock<Arc<crate::admin_sso::JwtAdminSso>>,
    /// A SIGHUP reload is queued (not started yet).
    hup_queued: AtomicBool,
    stats: Mutex<ReloadStats>,
}

/// Everything [`Controller::new`] needs.
pub struct Parts {
    pub path: PathBuf,
    pub config: Arc<Config>,
    pub live: LiveState,
    pub guard: GuardParts,
    pub dlp_degraded: Vec<&'static str>,
    pub api_tls: Option<CertSwap>,
    pub history: Arc<shield_history::HistorySink>,
    pub notifier: Option<shield_notify::Notifier>,
    pub blocks: Option<Arc<shield_block::AutoBlock>>,
    pub breaker: Option<Arc<shield_block::breaker::Breaker>>,
}

/// A checked new configuration, ready to be swapped in.
struct Prepared {
    config: Arc<Config>,
    snapshot: PreparedSnapshot,
    applied: Vec<String>,
    restart_required: Vec<String>,
    warnings: Vec<String>,
    dlp_degraded: Vec<&'static str>,
    /// The classifier model the new registry uses.
    classifier: Option<Arc<shield_guard::classifier::Engine>>,
    api_cert: Option<(CertSwap, PreparedCert)>,
    admin_cert: Option<(CertSwap, PreparedCert)>,
    /// New admin tokens / `Host` names (checked).
    admin_access: Option<(
        shield_admin::AdminAccessHandle,
        shield_admin::PreparedAccess,
    )>,
}

impl Controller {
    pub fn new(p: Parts) -> Self {
        Self {
            path: p.path,
            live: p.live,
            running: tokio::sync::Mutex::new(Running {
                config: p.config,
                guard: p.guard,
                dlp_degraded: p.dlp_degraded,
            }),
            api_tls: p.api_tls,
            admin_tls: OnceLock::new(),
            history: p.history,
            notifier: p.notifier,
            blocks: p.blocks,
            breaker: p.breaker,
            admin_access: OnceLock::new(),
            admin_sso: OnceLock::new(),
            hup_queued: AtomicBool::new(false),
            stats: Mutex::new(ReloadStats {
                applied_total: 0,
                rejected_total: 0,
                last_successful: true,
                last_success_unix_s: unix_now(),
            }),
        }
    }

    /// The admin listener's certificate handle, once it serves TLS (its
    /// certificate is rotated by reloads from then on).
    pub fn set_admin_tls(&self, swap: CertSwap) {
        let _ = self.admin_tls.set(swap);
    }

    /// The running admin API's token / `Host` name handle (rotated by
    /// reloads from then on).
    pub fn set_admin_access(&self, access: shield_admin::AdminAccessHandle) {
        let _ = self.admin_access.set(access);
    }

    /// The running admin API's single sign-on (`admin.jwt.revoked` and
    /// `admin.jwt.max_age_s` are replaced by reloads from then on).
    pub fn set_admin_sso(&self, sso: Arc<crate::admin_sso::JwtAdminSso>) {
        let _ = self.admin_sso.set(sso);
    }

    /// SIGHUP: queues a reload unless one is already queued (a burst of
    /// signals reloads once more after the running reload, not once per
    /// signal).
    pub fn sighup(self: &Arc<Self>) {
        if self.hup_queued.swap(true, Ordering::AcqRel) {
            tracing::info!("SIGHUP: a configuration reload is already queued");
            return;
        }
        let this = self.clone();
        tokio::spawn(async move {
            let running = this.running.lock().await;
            this.hup_queued.store(false, Ordering::Release);
            this.reload_locked(running, "sighup".into()).await;
        });
    }

    /// Reloads the configuration (one reload at a time).
    pub async fn reload(&self, trigger: String) -> ReloadReport {
        let running = self.running.lock().await;
        self.reload_locked(running, trigger).await
    }

    async fn reload_locked(
        &self,
        mut running: tokio::sync::MutexGuard<'_, Running>,
        trigger: String,
    ) -> ReloadReport {
        let started = Instant::now();
        crate::service::reloading();
        tracing::info!(trigger = %trigger, config = %self.path.display(), "reloading the configuration");
        let job = {
            let path = self.path.clone();
            let config = running.config.clone();
            let guard = running.guard.clone();
            let dlp_degraded = running.dlp_degraded.clone();
            let current = self.live.state();
            let (api_tls, admin_tls) = (self.api_tls.clone(), self.admin_tls.get().cloned());
            let admin_access = self.admin_access.get().cloned();
            tokio::task::spawn_blocking(move || {
                prepare(
                    &path,
                    &config,
                    &current,
                    &guard,
                    &dlp_degraded,
                    api_tls,
                    admin_tls,
                    admin_access,
                )
            })
        };
        let prepared = match job.await {
            Ok(r) => r,
            Err(e) => Err(format!("the reload task failed: {e}")),
        };
        let mut report = ReloadReport {
            outcome: ReloadOutcome::Rejected,
            trigger,
            config: self.path.display().to_string(),
            applied: Vec::new(),
            restart_required: Vec::new(),
            warnings: Vec::new(),
            error: None,
            duration_ms: 0,
        };
        match prepared {
            Err(e) => report.error = Some(e),
            Ok(p) => {
                // Commit: infallible from here on.
                self.live.install_prepared(p.snapshot);
                for (swap, cert) in [p.api_cert, p.admin_cert].into_iter().flatten() {
                    swap.install(cert);
                }
                let changed = |section: &str| p.applied.iter().any(|k| k.starts_with(section));
                if changed("auto_block.") {
                    if let Some(blocks) = &self.blocks {
                        blocks.reconfigure(&p.config.auto_block);
                    }
                }
                if changed("notify.") {
                    if let Some(n) = &self.notifier {
                        n.reconfigure(&p.config.notify);
                    }
                }
                if changed("halt.") {
                    if let Some(b) = &self.breaker {
                        b.reconfigure(&p.config.halt.auto);
                    }
                }
                if let Some((handle, access)) = p.admin_access {
                    handle.install(access);
                }
                // Single sign-on: the revocation list and the age limit.
                let mut sso_not_running = false;
                if changed("admin.jwt.") {
                    match (self.admin_sso.get(), p.config.admin.jwt.as_ref()) {
                        (Some(sso), Some(jwt)) => sso.set_policy(jwt),
                        _ => sso_not_running = true,
                    }
                }
                let targets_changed = changed("notify.targets");
                running.config = p.config.clone();
                running.dlp_degraded = p.dlp_degraded;
                running.guard.classifier = p.classifier;
                report.outcome = ReloadOutcome::Applied;
                report.applied = p.applied;
                report.restart_required = p.restart_required;
                report.warnings = p.warnings;
                if sso_not_running {
                    report.warnings.push(
                        "admin.jwt.revoked / admin.jwt.max_age_s: single sign-on is not running \
                         (see the admin_sso component in /admin/status); the new values apply \
                         when it starts (restart)"
                            .into(),
                    );
                }
                if targets_changed {
                    let w = self.sync_notify_targets(&p.config).await;
                    report.warnings.extend(w);
                }
            }
        }
        drop(running);
        report.duration_ms = started.elapsed().as_millis() as u64;
        self.record(&report).await;
        crate::service::reloaded(&reload_outcome(&report));
        report
    }

    /// Logs the outcome, updates the counters, records the event.
    async fn record(&self, report: &ReloadReport) {
        {
            let mut s = self.stats.lock().unwrap_or_else(|e| e.into_inner());
            match report.outcome {
                ReloadOutcome::Applied => {
                    s.applied_total += 1;
                    s.last_successful = true;
                    s.last_success_unix_s = unix_now();
                }
                ReloadOutcome::Rejected => {
                    s.rejected_total += 1;
                    s.last_successful = false;
                }
            }
        }
        let summary = report.summary();
        match report.outcome {
            ReloadOutcome::Applied => {
                tracing::info!(
                    trigger = %report.trigger,
                    applied = report.applied.len(),
                    restart_required = report.restart_required.len(),
                    duration_ms = report.duration_ms,
                    "{summary}"
                );
                if !report.restart_required.is_empty() {
                    tracing::warn!(
                        keys = %report.restart_required.join(", "),
                        "these settings changed in the configuration file but keep their running \
                         value until Shield is restarted"
                    );
                }
            }
            ReloadOutcome::Rejected => tracing::error!(
                trigger = %report.trigger,
                error = report.error.as_deref().unwrap_or(""),
                "{summary}"
            ),
        }
        for w in &report.warnings {
            tracing::warn!(target: "shield::reload", "{w}");
        }
        shield_proxy::reload::announce_reload(self.live.state().registry(), report).await;
    }

    /// Stores `notify.targets` in the history database and vets them like
    /// at startup (a target the SSRF policy refuses is disabled). Problems
    /// are returned as warnings (the reload itself is applied).
    async fn sync_notify_targets(&self, cfg: &Config) -> Vec<String> {
        let mut warnings = Vec::new();
        let store = self.history.store();
        if let Err(e) = store.sync_config_targets(&cfg.notify.targets).await {
            warnings.push(format!(
                "notify.targets: cannot store the webhook targets in the history database ({e}); \
                 the targets stored before keep working, reload again once it is writable"
            ));
        }
        let Some(notifier) = &self.notifier else {
            return warnings;
        };
        let deadline = tokio::time::Instant::now() + NOTIFY_VET_BUDGET;
        for t in &cfg.notify.targets {
            let vetted = tokio::time::timeout_at(deadline, notifier.vet_url(&t.url)).await;
            if let Ok(Err(shield_notify::VetError::Rejected(e))) = vetted {
                let id = shield_history::config_target_id(&t.url);
                store.disable_target(&id, &e);
                let reason = format!(
                    "notify target {id} disabled: {e}. To use an internal webhook receiver, add \
                     its network to notify.allowed_nets (or SHIELD_NOTIFY_ALLOWED_NETS) and restart"
                );
                self.history.report_degraded(
                    &format!("notify_target:{id}"),
                    &reason,
                    Severity::High,
                );
                warnings.push(reason);
            }
        }
        warnings
    }

    pub fn stats(&self) -> ReloadStats {
        *self.stats.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// `POST /admin/reload` through the shared [`Controller`].
pub struct AdminReloader(pub Arc<Controller>);

impl shield_admin::Reloader for AdminReloader {
    fn reload(
        &self,
        trigger: String,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ReloadReport> + Send>> {
        let c = self.0.clone();
        Box::pin(async move { c.reload(trigger).await })
    }

    fn stats(&self) -> ReloadStats {
        self.0.stats()
    }
}

/// Steps 1-3 of the module docs (blocking: file reads, regex compilation).
#[allow(clippy::too_many_arguments)]
fn prepare(
    path: &Path,
    running: &Config,
    current: &AppState,
    guard: &GuardParts,
    dlp_degraded: &[&'static str],
    api_tls: Option<CertSwap>,
    admin_tls: Option<CertSwap>,
    admin_access: Option<shield_admin::AdminAccessHandle>,
) -> Result<Prepared, String> {
    let loaded = crate::fsafe::load_config(path).map_err(|e| e.to_string())?;
    let pf = Preflight::run_with(&loaded, path, MediaCheck::Settings);
    if !pf.fatal.is_empty() {
        return Err(format!(
            "Shield would refuse to start with this configuration: {}",
            pf.fatal.join("; ")
        ));
    }
    let mut warnings: Vec<String> = loaded.warnings();
    warnings.extend(pf.warnings.iter().cloned());
    for (component, why) in pf.disabled.iter().chain(&pf.degraded) {
        // The response DLP is judged below, on the planned configuration.
        if component.starts_with("response_dlp") {
            continue;
        }
        warnings.push(format!("on the next restart, {component}: {why}"));
    }

    let plan = shield_config::reload::plan(running, &loaded).map_err(|e| e.to_string())?;
    let mut applied = plan.applied;
    let config = Arc::new(plan.effective);
    // The models directory is restart-required: the running classifier and
    // media inspector keep the models they loaded, and a start reads the
    // new directory. A start refuses to run without the classifier's files
    // there and would refuse every image, audio file and scanned page
    // without the media models, so both are verified (size and SHA-256, the
    // way a start verifies them) now, not at that start.
    if loaded.media_models_dir() != config.media_models_dir() {
        shield_guard::classifier::check(&loaded).map_err(|e| {
            format!(
                "Shield would refuse to start with this configuration: \
                 inbound.detectors.classifier: {e}"
            )
        })?;
        if let Some(problem) = crate::preflight::media_problem(&loaded, MediaCheck::Files) {
            let (crate::preflight::MediaProblem::Disabled(why)
            | crate::preflight::MediaProblem::Degraded(why)) = problem;
            return Err(format!(
                "inbound.media.inspect.models_dir: the media inspection models in {} do not \
                 verify, so the running models directory stays: {why}",
                loaded.media_models_dir().display()
            ));
        }
    }

    // Detectors, policy, request and response DLP from the planned
    // configuration; the guard model, block list, sinks, access record
    // receivers and active requests carried over.
    let mut fresh = shield_detect::register(Registry::new(), &config)
        .map_err(|e| format!("inbound.detectors: {e}"))?
        .with_policy(Arc::new(
            shield_policy::WeightedPolicy::new(&config).map_err(|e| format!("policy: {e}"))?,
        ));
    let opts = shield_dlp::DlpOptions::from_config(&config.response_dlp);
    let dlp = shield_dlp::DlpFactory::build(&config.response_dlp, &opts, false)
        .map_err(|e| format!("response_dlp: {e:#}"))?;
    let mut new_dlp_degraded = Vec::new();
    for d in dlp.degraded {
        if !dlp_degraded.contains(&d.part) {
            return Err(format!(
                "{}: {} (the running {} keeps working)",
                d.part, d.reason, d.part
            ));
        }
        warnings.push(format!("{} is still off: {}", d.part, d.reason));
        new_dlp_degraded.push(d.part);
    }
    if !dlp.factory.is_empty() {
        fresh = fresh.with_response_inspector(Arc::new(dlp.factory));
    }
    // Request-side DLP from the planned configuration.
    fresh = shield_dlp::register_prompt(fresh, &config.inbound.dlp)
        .map_err(|e| format!("inbound.dlp: {e:#}"))?;
    for d in &guard.detectors {
        fresh = fresh.with_detector(d.clone());
    }
    for m in &guard.moderators {
        fresh = fresh.with_response_moderator(m.clone());
    }
    // The classifier with the planned settings, on the running model when
    // it is the same one (loading a new one is blocking work: this runs on
    // a blocking thread). Turned off, the loaded model is kept (see
    // `GuardParts`).
    let (fresh, classifier) =
        shield_guard::classifier::register(fresh, &config, guard.classifier.as_ref())
            .map_err(|e| format!("inbound.detectors.classifier: {e}"))?;
    let classifier = classifier.or_else(|| guard.classifier.clone());
    let registry = shield_proxy::reload::carry_registry(current.registry(), fresh);
    let state = current
        .reconfigured(config.clone(), registry)
        .map_err(|e| e.to_string())?;
    if applied.iter().any(|k| k == "inbound.risk.enabled") && state.risk_state_in_memory_only() {
        warnings.push(
            "inbound.risk.enabled: the risk tracker was off when Shield started, so its scores \
             are kept in memory only until a restart (the risk state file is not written)"
                .into(),
        );
    }

    // Admin tokens (with roles, expiry, networks), `Host` names and
    // `admin.allowed_ips`: checked now, swapped together at the commit.
    // One-time-code secrets are files: like certificates they are re-read
    // on every reload, also when no key changed (rotation replaces the
    // file in place). An unusable secret file rejects the reload.
    let admin_keys = applied.iter().any(|k| {
        k.starts_with("admin.tokens")
            || k.starts_with("admin.allowed_hosts")
            || k.starts_with("admin.allowed_ips")
            || k.starts_with("admin.mfa")
    }) || config
        .admin
        .tokens
        .iter()
        .any(|t| t.totp_secret_file.is_some());
    let admin_access = match admin_access.filter(|_| admin_keys) {
        Some(handle) => {
            let access = handle
                .prepare_config(&config.admin)
                .map_err(|e| format!("admin.tokens: {e}"))?;
            if access.locks_out(&handle) {
                warnings.push(
                    "admin.tokens is empty: the admin API refuses every request from now on \
                     (SIGHUP still reloads the configuration)"
                        .into(),
                );
            }
            let expired = access.expired_ids(shield_core::datetime::UtcDateTime::now());
            if !expired.is_empty() {
                warnings.push(format!(
                    "admin.tokens: already expired, not accepted: {}",
                    expired.join(", ")
                ));
            }
            Some((handle, access))
        }
        None => {
            if admin_keys {
                warnings.push(
                    "admin.tokens / admin.allowed_hosts / admin.allowed_ips: the admin API is not \
                     running; the new values apply when it starts (restart)"
                        .into(),
                );
            }
            None
        }
    };

    // Certificates of the running TLS listeners, re-read even when the
    // paths are unchanged (rotation replaces the files in place).
    let mut cert = |swap: Option<CertSwap>,
                    tls: Option<&shield_config::TlsConfig>,
                    key: &str|
     -> Result<Option<(CertSwap, PreparedCert)>, String> {
        let (Some(swap), Some(tls)) = (swap, tls.filter(|t| t.enabled)) else {
            return Ok(None);
        };
        let prepared = swap.prepare(tls).map_err(|e| format!("{key}: {e}"))?;
        if prepared.changed {
            applied.push(format!("{key}.cert"));
        }
        Ok(Some((swap, prepared)))
    };
    let api_cert = cert(api_tls, config.tls.as_ref(), "tls")?;
    let admin_cert = cert(admin_tls, config.admin.tls.as_ref(), "admin.tls")?;
    applied.sort();
    applied.dedup();
    Ok(Prepared {
        config,
        snapshot: LiveState::prepare(state),
        applied,
        restart_required: plan.restart_required,
        warnings,
        dlp_degraded: new_dlp_degraded,
        classifier,
        api_cert,
        admin_cert,
        admin_access,
    })
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// systemd's status line after a reload says what happened, in one
    /// line.
    #[test]
    fn reload_outcome_for_the_status_line() {
        let mut r = ReloadReport {
            outcome: ReloadOutcome::Applied,
            trigger: "sighup".into(),
            config: "/etc/shield/shield.yaml".into(),
            applied: vec!["auto_block.strike_threshold".into()],
            restart_required: Vec::new(),
            warnings: Vec::new(),
            error: None,
            duration_ms: 3,
        };
        assert_eq!(reload_outcome(&r), "applied (1 setting(s) changed)");
        r.restart_required = vec!["upstream.url".into()];
        assert_eq!(
            reload_outcome(&r),
            "applied (1 setting(s) changed; restart required for: upstream.url)"
        );
        r.outcome = ReloadOutcome::Rejected;
        r.error = Some("invalid configuration:\n  - listen.api: bad".into());
        let s = crate::service::one_line(&reload_outcome(&r));
        assert!(s.starts_with("REJECTED, the running configuration stays: invalid"));
        assert!(!s.contains('\n'));
    }
}

/// The in-process classifier across reloads, with its real model: the
/// directory `SHIELD_CLASSIFIER_MODELS` (else `SHIELD_MEDIA_MODELS`)
/// names. Skipped without it, unless `SHIELD_CLASSIFIER_MODELS_REQUIRED=1`.
#[cfg(test)]
mod classifier_tests {
    use super::*;

    fn models_dir() -> Option<PathBuf> {
        let required = std::env::var("SHIELD_CLASSIFIER_MODELS_REQUIRED").as_deref() == Ok("1");
        let dir = ["SHIELD_CLASSIFIER_MODELS", "SHIELD_MEDIA_MODELS"]
            .iter()
            .find_map(|k| std::env::var_os(k).filter(|v| !v.is_empty()))
            .map(PathBuf::from);
        match dir {
            Some(d)
                if shield_guard::classifier::files::verify(
                    &d,
                    &shield_guard::classifier::MODELS[0],
                )
                .is_ok() =>
            {
                Some(d)
            }
            other => {
                assert!(
                    !required,
                    "SHIELD_CLASSIFIER_MODELS_REQUIRED=1 but the classifier model is not in {other:?}"
                );
                eprintln!("SKIPPED: no classifier model (set SHIELD_CLASSIFIER_MODELS)");
                None
            }
        }
    }

    fn yaml(dir: &Path, settings: &str) -> String {
        format!(
            "upstream: {{ url: 'http://127.0.0.1:1' }}\n\
             auth: {{ keys: [ {{ id: a, key: secret }} ] }}\n\
             history: {{ url: 'sqlite::memory:' }}\n\
             inbound:\n  \
               media: {{ max_items: 0, inspect: {{ models_dir: '{}' }} }}\n  \
               detectors:\n    \
                 classifier: {{ enabled: true{settings} }}\n",
            dir.display()
        )
    }

    /// About 2,700 tokens of ordinary text: six windows.
    fn report() -> String {
        let line = "The quarterly report shows that revenue grew by four percent, driven by \
                    steady demand in the northern region.";
        vec![line; 120].join(" ")
    }

    /// A reload applies new classifier settings on the running model (its
    /// request allowance refuses a request before any inference), and
    /// verifies the classifier's files in a new models directory: without
    /// them the reload is refused, as a start would be.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_reload_applies_classifier_settings_and_checks_a_new_models_directory() {
        let Some(dir) = models_dir() else { return };
        let running = Arc::new(crate::fsafe::parse_config(&yaml(&dir, "")).unwrap());
        let (registry, engine) =
            shield_guard::classifier::register(Registry::new(), &running, None).unwrap();
        let engine = engine.unwrap();
        let current = AppState::new(running.clone(), registry).unwrap();
        let guard = GuardParts {
            classifier: Some(engine.clone()),
            ..Default::default()
        };
        let file = tempfile::NamedTempFile::new().unwrap();
        let prepare_with = |text: String| {
            std::fs::write(file.path(), text).unwrap();
            prepare(
                file.path(),
                &running,
                &current,
                &guard,
                &[],
                None,
                None,
                None,
            )
        };

        // New settings, the same model and directory: the running engine.
        let p = match prepare_with(yaml(&dir, ", max_request_windows: 4")) {
            Ok(p) => p,
            Err(e) => panic!("{e}"),
        };
        assert!(Arc::ptr_eq(p.classifier.as_ref().unwrap(), &engine));
        let live = LiveState::new(current.clone());
        live.install_prepared(p.snapshot);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(shield_proxy::serve_live(listener, live, None, async {
            let _ = stopped.await;
        }));
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let chat = |text: String| {
            client
                .post(&url)
                .bearer_auth("secret")
                .json(&serde_json::json!({
                    "model": "m",
                    "messages": [{"role": "user", "content": text}],
                }))
                .send()
        };
        let before = engine.inferences();
        // Over the request's allowance: refused (`over_limit: refuse`).
        let resp = chat(report()).await.unwrap();
        assert_eq!(resp.status(), 413);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], "classifier_limit_exceeded", "{body}");
        assert_eq!(engine.inferences(), before, "refused before any inference");
        // A short prompt is judged (one window) and forwarded.
        let resp = chat("What is the capital of France?".into()).await.unwrap();
        assert!(![403, 503].contains(&resp.status().as_u16()));
        assert_eq!(engine.inferences(), before + 1);
        let _ = stop.send(());

        // Another models directory without the files: refused, as a start
        // would be.
        let empty = tempfile::tempdir().unwrap();
        let e = match prepare_with(yaml(empty.path(), "")) {
            Ok(_) => panic!("a models directory without the classifier was accepted"),
            Err(e) => e,
        };
        assert!(
            e.contains("refuse to start")
                && e.contains("prompt-injection-guard-small")
                && e.contains(&empty.path().display().to_string()),
            "{e}"
        );
        // With the files there: accepted; the directory is read at the
        // next start, the running engine stays until then.
        #[cfg(unix)]
        {
            let other = tempfile::tempdir().unwrap();
            for f in shield_guard::classifier::MODELS[0].files() {
                std::os::unix::fs::symlink(dir.join(f.file), other.path().join(f.file)).unwrap();
            }
            let p = match prepare_with(yaml(other.path(), "")) {
                Ok(p) => p,
                Err(e) => panic!("{e}"),
            };
            assert!(
                p.restart_required
                    .iter()
                    .any(|k| k.starts_with("inbound.media")),
                "{:?}",
                p.restart_required
            );
            assert!(Arc::ptr_eq(p.classifier.as_ref().unwrap(), &engine));
        }
    }
}

/// A reload that names another models directory verifies the media
/// inspection models there (size and SHA-256, as a start does) and is
/// refused when they do not verify; the running configuration stays.
#[cfg(test)]
mod media_models_tests {
    use super::*;

    /// A configuration with media on, audio off (OCR models only) and the
    /// classifier off, whose models directory is `dir`.
    fn yaml(dir: &Path, media: &str) -> String {
        format!(
            "upstream: {{ url: 'http://127.0.0.1:1' }}\n\
             auth: {{ keys: [ {{ id: a, key: secret }} ] }}\n\
             history: {{ url: 'sqlite::memory:' }}\n\
             inbound:\n  \
               media: {{ {media}inspect: {{ models_dir: '{}', audio: {{ enabled: false }} }} }}\n",
            dir.display()
        )
    }

    /// Runs `prepare` for the configuration `text` against a running one
    /// whose models directory is `running_dir`.
    fn reload(running_dir: &Path, text: &str) -> Result<Prepared, String> {
        let running = Arc::new(crate::fsafe::parse_config(&yaml(running_dir, "")).unwrap());
        let current = AppState::new(running.clone(), Registry::new()).unwrap();
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), text).unwrap();
        prepare(
            file.path(),
            &running,
            &current,
            &GuardParts::default(),
            &[],
            None,
            None,
            None,
        )
    }

    fn rejected(r: Result<Prepared, String>) -> String {
        match r {
            Ok(_) => panic!("a models directory that does not verify was accepted"),
            Err(e) => e,
        }
    }

    fn ocr_files() -> Vec<&'static shield_media::models::ModelFile> {
        let cfg = crate::fsafe::parse_config(&yaml(Path::new("/unused"), "")).unwrap();
        shield_media::models::required_for(&shield_proxy::inspect_config(&cfg))
    }

    #[test]
    fn a_new_models_directory_without_the_media_models_is_refused() {
        let running = tempfile::tempdir().unwrap();
        let empty = tempfile::tempdir().unwrap();
        let e = rejected(reload(running.path(), &yaml(empty.path(), "")));
        assert!(
            e.contains("inbound.media.inspect.models_dir")
                && e.contains(&empty.path().display().to_string())
                && e.contains("do not verify")
                && e.contains(ocr_files()[0].file),
            "{e}"
        );
    }

    #[test]
    fn a_new_models_directory_with_a_wrong_file_is_refused() {
        let running = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        for f in ocr_files() {
            std::fs::write(other.path().join(f.file), b"not the model").unwrap();
        }
        let e = rejected(reload(running.path(), &yaml(other.path(), "")));
        assert!(
            e.contains("do not verify") && e.contains("size 13 != expected"),
            "{e}"
        );
    }

    /// Nothing to verify when media inspection is off or the directory is
    /// the running one (the models of a running Shield were verified when
    /// it started).
    #[test]
    fn the_media_models_are_not_checked_when_the_directory_does_not_change() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let p = reload(dir.path(), &yaml(dir.path(), "")).map(|_| ());
        assert!(p.is_ok(), "{p:?}");
        let p = reload(dir.path(), &yaml(other.path(), "max_items: 0, ")).map(|_| ());
        assert!(p.is_ok(), "{p:?}");
    }

    /// With the verified files in the new directory (a directory that has
    /// them: `SHIELD_MEDIA_MODELS`), the reload is accepted and the new
    /// directory waits for a restart.
    #[cfg(unix)]
    #[test]
    fn a_new_models_directory_with_the_media_models_is_accepted() {
        let Some(models) = std::env::var_os("SHIELD_MEDIA_MODELS")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
        else {
            eprintln!("SKIPPED: no media models (set SHIELD_MEDIA_MODELS)");
            return;
        };
        if shield_media::models::verify_files(&models, &ocr_files()).is_err() {
            eprintln!("SKIPPED: SHIELD_MEDIA_MODELS does not hold the OCR models");
            return;
        }
        let running = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        for f in ocr_files() {
            std::os::unix::fs::symlink(models.join(f.file), other.path().join(f.file)).unwrap();
        }
        let p = reload(running.path(), &yaml(other.path(), "")).map(|p| p.restart_required);
        match p {
            Ok(keys) => assert!(
                keys.iter().any(|k| k.starts_with("inbound.media")),
                "{keys:?}"
            ),
            Err(e) => panic!("{e}"),
        }
    }
}
