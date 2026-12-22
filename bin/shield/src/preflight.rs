//! Pre-flight checks shared by `shield --check` and startup, so `--check`
//! reports what a restart would do.
//!
//! Three outcomes:
//!
//! - fatal: Shield refuses to start, because serving without it would be
//!   unsafe (API TLS certificate, JWT keys, invalid `response_dlp`
//!   settings, the history encryption key, a world-writable config file);
//! - disabled: an optional component is not started and the proxy runs
//!   without it (admin API: refused non-loopback address or unusable
//!   `admin.tls` files; `auto_block.kernel_drop` with an invalid set name;
//!   the integrity probe with an unreadable `prompts_file`; the canary
//!   check with an unreadable or empty `response_dlp.canary.tokens_file`,
//!   whatever `failure_policy` says: that policy is about inspection
//!   failures at runtime; media inspection with invalid
//!   `inbound.media.inspect` settings: text is served, every media item is
//!   refused). Logged as errors and announced as `system.degraded` events
//!   at startup;
//! - degraded: a component starts with reduced function (media inspection
//!   when the models of an engine are missing or fail their SHA-256: the
//!   kinds that need them are refused, text and the other kinds are
//!   served). Checked by `--check` and `shield doctor`; at startup loading
//!   the models verifies them and reports the same per kind;
//! - warnings: file ownership / permissions worth fixing.
//!
//! Listener binds can only fail at startup; they disable the admin API or
//! the egress guard the same way (the API listener is fatal).

use std::path::Path;

use shield_config::Config;
use tokio_rustls::TlsAcceptor;

use crate::doctor;

/// Component names (also the `detector` of their `system.degraded` event).
pub const ADMIN: &str = "admin";

pub const KERNEL_DROP: &str = "kernel_drop";
pub const EGRESS: &str = "egress";
/// Syslog forwarding (`siem`).
pub const SIEM: &str = "siem";
/// Block-state replication between instances (`cluster`).
pub const CLUSTER: &str = "cluster";
/// The second factor of an admin token (`admin.tokens[].totp_secret_file`).
pub const ADMIN_MFA: &str = "admin_mfa";
/// Single sign-on of the admin API (`admin.jwt`).
pub const ADMIN_SSO: &str = "admin_sso";
/// The web console of the admin API (`admin.console`).
pub const ADMIN_CONSOLE: &str = "admin_console";

/// Shortest `SHIELD_ADMIN_TOKEN` the admin API accepts.
pub const MIN_ENV_TOKEN_CHARS: usize = 16;

/// `SHIELD_ADMIN_TOKEN`, trimmed (the CLI trims it too): `Ok(None)` when
/// unset or blank, `Err(why)` when it is too short to resist guessing (the
/// failed-login throttle is per client address); such a token is not
/// accepted by the admin API.
pub fn env_admin_token() -> Result<Option<String>, String> {
    let Ok(raw) = std::env::var(crate::admin_ops::TOKEN_ENV) else {
        return Ok(None);
    };
    let t = raw.trim();
    if t.is_empty() {
        return Ok(None);
    }
    if t.chars().count() < MIN_ENV_TOKEN_CHARS {
        return Err(format!(
            "SHIELD_ADMIN_TOKEN is shorter than {MIN_ENV_TOKEN_CHARS} characters: the admin API \
             does NOT accept it (a short token can be guessed). Use a random token, e.g. the one \
             `shield init` writes to secrets/admin-token, or admin.tokens"
        ));
    }
    Ok(Some(t.to_string()))
}

/// Result of [`Preflight::run`].
#[derive(Debug, Default)]
pub struct Preflight {
    /// Problems that stop Shield from starting.
    pub fatal: Vec<String>,
    /// Optional components that will not be started: (component, reason).
    pub disabled: Vec<(&'static str, String)>,
    /// Components that start with reduced function: (component, reason).
    pub degraded: Vec<(&'static str, String)>,
    /// File ownership / permission warnings (configuration warnings are
    /// [`Config::warnings`]).
    pub warnings: Vec<String>,
}

/// What a media check verifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaCheck {
    /// The settings and the model files (size and SHA-256 of about 1 GB
    /// with whisper-small): `--check`, `shield doctor`.
    Files,
    /// The settings only: startup, where loading the models verifies them.
    Settings,
}

/// Why media inspection would not work fully.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaProblem {
    /// Invalid settings: no media is inspected (all refused).
    Disabled(String),
    /// Models of some engines missing: their kinds are refused.
    Degraded(String),
}

impl Preflight {
    /// Checks `cfg` (loaded from `config_path`) and the files it names,
    /// including the media models, and builds the detectors, the policy
    /// and the guard model client the way a start does (`--check`: a
    /// setting the start refuses is fatal here too).
    pub fn run(cfg: &Config, config_path: &Path) -> Self {
        let mut p = Self::run_with(cfg, config_path, MediaCheck::Files);
        if p.fatal.is_empty() {
            p.registry(cfg);
        }
        p
    }

    /// [`Self::run`] with the media check of `media` and without building
    /// the registry (the start and a reload build it themselves and stop
    /// on its errors).
    pub fn run_with(cfg: &Config, config_path: &Path, media: MediaCheck) -> Self {
        let mut p = Self {
            disabled: cfg.disabled_components(),
            ..Self::default()
        };
        // Before anything opens them: a FIFO named by the configuration
        // would block the start (or `--check`) forever, a device or a huge
        // file would be read into memory.
        p.fatal.extend(unusable_named_files(cfg));
        if !p.fatal.is_empty() {
            return p;
        }
        p.files(cfg, config_path);
        if let Err(e) = shield_proxy::tls::acceptor(cfg.tls.as_ref()) {
            p.fatal.push(format!("tls: {e}"));
        }
        if cfg.listen.admin.is_some() && !p.is_disabled(ADMIN) {
            if let Err(why) = env_admin_token() {
                p.warnings.push(why);
            }
            if let Err(e) = admin_acceptor(cfg) {
                p.disabled.push((
                    ADMIN,
                    format!(
                        "admin.tls: {e}; the admin API is NOT started (the proxy runs normally; \
                         fix the file and restart)"
                    ),
                ));
            }
        }
        if cfg.listen.admin.is_some() && !p.is_disabled(ADMIN) {
            // A token whose one-time-code secret cannot be used is refused
            // (never accepted with one factor); the others keep working.
            for t in &cfg.admin.tokens {
                let Some(file) = &t.totp_secret_file else {
                    continue;
                };
                if let Err(e) = shield_admin::totp::load_secret_file(file) {
                    p.degraded.push((
                        ADMIN_MFA,
                        format!(
                            "admin token {:?}: totp_secret_file: {e}; that token is refused \
                             until the file is fixed (the other tokens and the proxy work)",
                            t.id
                        ),
                    ));
                }
            }
            // The web console is not served in clear text beyond loopback
            // (the admin API itself keeps running).
            if cfg.admin.console.enabled {
                if let Some(addr) = cfg.listen.admin {
                    let tls = cfg.admin.tls.as_ref().is_some_and(|t| t.enabled);
                    if let Err(why) = shield_admin::console::serve_check(addr, tls) {
                        p.disabled.push((ADMIN_CONSOLE, why));
                    }
                }
            }
            // Single sign-on: unusable key files turn it off, nothing else.
            if let Some(jwt) = &cfg.admin.jwt {
                if let Err(e) = crate::admin_sso::from_config(jwt) {
                    p.degraded.push((
                        ADMIN_SSO,
                        format!("{e}; single sign-on is off, admin.tokens keep working"),
                    ));
                }
            }
        }
        if let Err(e) = shield_siem::check(&cfg.siem) {
            p.disabled.push((
                SIEM,
                format!(
                    "{e}; syslog forwarding is NOT started (the proxy runs normally; fix it and \
                     restart)"
                ),
            ));
        }
        if let Err(e) = shield_cluster::check(&cfg.cluster) {
            p.disabled.push((
                CLUSTER,
                format!(
                    "{e}; block-state replication is NOT started: this instance keeps its own \
                     block list (the proxy runs normally; fix it and restart)"
                ),
            ));
        }
        if let Err(e) = shield_proxy::integrity_prompts(&cfg.integrity_probe) {
            p.disabled.push((
                shield_proxy::INTEGRITY_PROBE,
                format!("{e}; the refusal-integrity probe is disabled (the proxy runs normally)"),
            ));
        }
        match media_problem(cfg, media) {
            Some(MediaProblem::Disabled(why)) => {
                p.disabled.push((shield_proxy::MEDIA_INSPECTION, why))
            }
            Some(MediaProblem::Degraded(why)) => {
                p.degraded.push((shield_proxy::MEDIA_INSPECTION, why))
            }
            None => {}
        }
        if let Some(jwt) = &cfg.auth.jwt {
            if let Err(e) = shield_proxy::jwt::JwtVerifier::new(jwt) {
                p.fatal.push(format!("auth.jwt: {e}"));
            }
        }
        let dlp = shield_dlp::DlpOptions::from_config(&cfg.response_dlp);
        match shield_dlp::DlpFactory::build(&cfg.response_dlp, &dlp, false) {
            Ok(b) => p.disabled.extend(
                b.degraded
                    .into_iter()
                    .map(|d| (d.part, format!("{} (the proxy runs normally)", d.reason))),
            ),
            Err(e) => p.fatal.push(format!("response_dlp: {e:#}")),
        }
        if let Err(e) = shield_dlp::register_prompt(shield_core::Registry::new(), &cfg.inbound.dlp)
        {
            p.fatal.push(format!("inbound.dlp: {e:#}"));
        }
        if let Some(k) = &cfg.history.raw_encryption_key_file {
            if let Err(e) = shield_history::crypto::load_key_file(k) {
                p.fatal
                    .push(format!("history.raw_encryption_key_file: {e}"));
            }
        }
        p
    }

    /// What `build_registry` (startup) and a reload refuse: invalid
    /// detector settings (free-form `inbound.detectors.<name>`), policy
    /// options, the guard model client and the classifier model files.
    fn registry(&mut self, cfg: &Config) {
        if let Err(e) = shield_detect::register(shield_core::Registry::new(), cfg) {
            self.fatal.push(format!("inbound.detectors: {e}"));
        }
        if let Err(e) = shield_policy::WeightedPolicy::new(cfg) {
            self.fatal.push(format!("policy: {e}"));
        }
        if let Err(e) = shield_guard::register(shield_core::Registry::new(), cfg) {
            self.fatal.push(format!("guard: {e}"));
        }
        // The in-process classifier's model files (size and SHA-256 of
        // about 300 MB): a start refuses to run without them.
        if let Err(e) = shield_guard::classifier::check(cfg) {
            self.fatal
                .push(format!("inbound.detectors.classifier: {e}"));
        }
    }

    /// True when `component` will not be started.
    pub fn is_disabled(&self, component: &str) -> bool {
        self.disabled.iter().any(|(c, _)| *c == component)
    }

    fn files(&mut self, cfg: &Config, config_path: &Path) {
        // A world-writable config means anyone can rewrite the security
        // policy: refuse (fixable with chmod). A foreign owner alone (a
        // Docker bind mount of a host file) only warns.
        if let Some(m) = doctor::config_file_world_writable(config_path) {
            self.fatal.push(m);
        }
        if let Some(m) = doctor::config_file_foreign_owner(config_path) {
            self.warnings.push(m);
        }
        // The unit that runs this configuration must leave Shield the
        // time to drain (`listen.shutdown_grace_s`).
        #[cfg(unix)]
        if let Some(w) = crate::provision::stop_timeout_warning(
            cfg,
            config_path,
            &crate::provision::Layout::system(),
        ) {
            self.warnings.push(w);
        }
        let canary = cfg.response_dlp.canary.as_ref().map(|c| &c.tokens_file);
        for f in std::iter::once(config_path).chain(canary.map(|p| p.as_path())) {
            if let Some(m) = doctor::loose_mode(f) {
                self.warnings.push(format!(
                    "{} is accessible to group/other (mode {m:04o}); run: chmod 600 {}",
                    f.display(),
                    f.display()
                ));
            }
        }
    }
}

/// Largest file the configuration may name (certificates, keys, token and
/// prompt lists are far smaller).
const MAX_NAMED_FILE: u64 = 64 << 20;

/// Every file the configuration names that Shield reads at start or on
/// reload, with its key.
pub fn named_files(cfg: &Config) -> Vec<(String, &Path)> {
    let mut out: Vec<(String, &Path)> = Vec::new();
    for (key, t) in [
        ("tls", cfg.tls.as_ref()),
        ("admin.tls", cfg.admin.tls.as_ref()),
    ] {
        if let Some(t) = t.filter(|t| t.enabled) {
            out.push((format!("{key}.cert"), &t.cert));
            out.push((format!("{key}.key"), &t.key));
            if let Some(ca) = &t.client_ca {
                out.push((format!("{key}.client_ca"), ca));
            }
        }
    }
    for t in &cfg.admin.tokens {
        if let Some(f) = &t.totp_secret_file {
            out.push((format!("admin.tokens[{}].totp_secret_file", t.id), f));
        }
    }
    if let Some(j) = &cfg.admin.jwt {
        out.extend(
            j.public_keys
                .iter()
                .map(|k| ("admin.jwt.public_keys".into(), k.as_path())),
        );
    }
    if let Some(j) = &cfg.auth.jwt {
        out.extend(
            j.public_keys
                .iter()
                .map(|k| ("auth.jwt.public_keys".into(), k.as_path())),
        );
    }
    if let Some(c) = &cfg.response_dlp.canary {
        out.push(("response_dlp.canary.tokens_file".into(), &c.tokens_file));
    }
    if let Some(f) = &cfg.integrity_probe.prompts_file {
        out.push(("integrity_probe.prompts_file".into(), f));
    }
    if let Some(f) = &cfg.history.raw_encryption_key_file {
        out.push(("history.raw_encryption_key_file".into(), f));
    }
    for t in &cfg.siem.targets {
        if let Some(tls) = &t.tls {
            for (k, f) in [
                ("ca", &tls.ca),
                ("client_cert", &tls.client_cert),
                ("client_key", &tls.client_key),
            ] {
                if let Some(f) = f {
                    out.push((format!("siem.targets[].tls.{k}"), f));
                }
            }
        }
    }
    if let Some(t) = &cfg.cluster.tls {
        out.push(("cluster.tls.cert".into(), &t.cert));
        out.push(("cluster.tls.key".into(), &t.key));
        if let Some(ca) = &t.ca {
            out.push(("cluster.tls.ca".into(), ca));
        }
    }
    if let Some(f) = &cfg.cluster.secret_file {
        out.push(("cluster.secret_file".into(), f));
    }
    out
}

/// Files the configuration names that exist but cannot be read as a
/// file: not a regular file (a FIFO blocks the reader, a device never
/// ends) or larger than [`MAX_NAMED_FILE`]. Missing or unreadable files
/// are left to the checks that read them.
fn unusable_named_files(cfg: &Config) -> Vec<String> {
    named_files(cfg)
        .into_iter()
        .filter_map(|(key, path)| {
            let md = std::fs::metadata(path).ok()?;
            if !md.is_file() {
                let what = describe_type(&md);
                return Some(format!(
                    "{key}: {} is {what}, not a regular file; Shield reads it at start and on \
                     reload (it would block or never end): point {key} at a regular file",
                    path.display()
                ));
            }
            (md.len() > MAX_NAMED_FILE).then(|| {
                format!(
                    "{key}: {} is {} bytes, larger than the {MAX_NAMED_FILE} bytes a file named \
                     by the configuration may have",
                    path.display(),
                    md.len()
                )
            })
        })
        .collect()
}

fn describe_type(md: &std::fs::Metadata) -> &'static str {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let t = md.file_type();
        if t.is_fifo() {
            return "a FIFO (named pipe)";
        }
        if t.is_char_device() || t.is_block_device() {
            return "a device";
        }
        if t.is_socket() {
            return "a socket";
        }
    }
    if md.is_dir() {
        "a directory"
    } else {
        "not a regular file"
    }
}

/// Why media inspection would not work fully (settings refused by the
/// inspector; with [`MediaCheck::Files`] also models missing or invalid,
/// per kind), naming the fix. `None` when media are off
/// (`inbound.media.max_items: 0`) or everything configured verifies.
pub fn media_problem(cfg: &Config, check: MediaCheck) -> Option<MediaProblem> {
    if !cfg.inbound.media.enabled() {
        return None;
    }
    let ic = shield_proxy::inspect_config(cfg);
    if let Err(e) = ic.validate() {
        return Some(MediaProblem::Disabled(format!(
            "inbound.media.inspect: {e}; images, audio and files are refused (503 \
             media_inspection_unavailable; the proxy serves text normally)"
        )));
    }
    if check == MediaCheck::Settings {
        return None;
    }
    shield_proxy::media_degraded_reason(&shield_media::Availability::check(&ic))
        .map(MediaProblem::Degraded)
}

/// The admin listener's TLS acceptor (`None`: plaintext).
pub fn admin_acceptor(cfg: &Config) -> Result<Option<TlsAcceptor>, shield_proxy::tls::TlsError> {
    shield_proxy::tls::acceptor(cfg.admin.tls.as_ref().filter(|t| t.enabled))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The canary check's component name (its DLP part name).
    pub const CANARY: &str = "response_dlp.canary";

    fn cfg(extra: &str) -> Config {
        Config::from_yaml_str_with(
            &format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: secret }} ] }}\nhistory: {{ url: 'sqlite::memory:' }}\n{extra}"
            ),
            |_| None,
        )
        .unwrap()
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let d =
            std::env::temp_dir().join(format!("shield-preflight-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn optional_components_are_disabled_not_fatal() {
        let dir = tmp("optional");
        let path = dir.join("shield.yaml");
        std::fs::write(&path, "x").unwrap();
        let missing = dir.join("missing.pem");
        let c = cfg(&format!(
            "listen: {{ admin: '127.0.0.1:9000' }}\nadmin: {{ tls: {{ cert: {m:?}, key: {m:?} }} }}\n\
             integrity_probe: {{ enabled: true, prompts_file: {m:?} }}\n\
             auto_block: {{ kernel_drop: {{ enabled: true, ipset: 'bad-name' }} }}\n",
            m = missing
        ));
        let p = Preflight::run(&c, &path);
        assert!(p.fatal.is_empty(), "{:?}", p.fatal);
        for c in [ADMIN, KERNEL_DROP, shield_proxy::INTEGRITY_PROBE] {
            assert!(p.is_disabled(c), "{c}: {:?}", p.disabled);
        }
        let admin = &p.disabled.iter().find(|(c, _)| *c == ADMIN).unwrap().1;
        assert!(admin.contains("missing.pem"), "{admin}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn unusable_api_tls_is_fatal_an_unusable_canary_file_only_disables() {
        let dir = tmp("fatal");
        let path = dir.join("shield.yaml");
        std::fs::write(&path, "x").unwrap();
        let missing = dir.join("missing.pem");
        let empty = dir.join("empty.txt");
        std::fs::write(&empty, "# no tokens\n").unwrap();
        let c = cfg(&format!(
            "tls: {{ cert: {m:?}, key: {m:?} }}\nresponse_dlp: {{ canary: {{ tokens_file: {m:?} }} }}\n",
            m = missing
        ));
        let p = Preflight::run(&c, &path);
        assert_eq!(p.fatal.len(), 1, "{:?}", p.fatal);
        assert!(p.fatal[0].starts_with("tls:"), "{:?}", p.fatal);
        // Whatever the global failure_policy (it is about runtime
        // inspection failures; the default is closed): canary off, not fatal.
        for policy in ["closed", "open"] {
            for file in [&missing, &empty] {
                let c = cfg(&format!(
                    "failure_policy: {policy}\nresponse_dlp: {{ canary: {{ tokens_file: {f:?} }} }}\n",
                    f = file
                ));
                let p = Preflight::run(&c, &path);
                assert!(p.fatal.is_empty(), "{policy} {file:?}: {:?}", p.fatal);
                assert!(p.is_disabled(CANARY), "{policy} {file:?}: {:?}", p.disabled);
                let why = &p.disabled.iter().find(|(c, _)| *c == CANARY).unwrap().1;
                assert!(why.contains("canary check is off"), "{why}");
            }
        }
        // Invalid DLP settings stay fatal.
        let c = cfg("response_dlp: { pii: { nope: redact } }\n");
        let p = Preflight::run(&c, &path);
        assert!(
            p.fatal.iter().any(|f| f.starts_with("response_dlp:")),
            "{:?}",
            p.fatal
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Missing models degrade media inspection per kind (text and
    /// text-based documents are still served): the reason names each kind
    /// and the fix; media off means nothing to check; startup checks only
    /// the settings (loading verifies the files).
    #[test]
    fn missing_media_models_degrade_media_inspection() {
        let dir = tmp("media");
        let path = dir.join("shield.yaml");
        std::fs::write(&path, "x").unwrap();
        let models = dir.join("models");
        let c = cfg(&format!(
            "inbound: {{ media: {{ inspect: {{ models_dir: {models:?} }} }} }}\n"
        ));
        let p = Preflight::run(&c, &path);
        assert!(p.fatal.is_empty(), "{:?}", p.fatal);
        assert!(!p.is_disabled(shield_proxy::MEDIA_INSPECTION));
        let why = &p
            .degraded
            .iter()
            .find(|(c, _)| *c == shield_proxy::MEDIA_INSPECTION)
            .expect("media inspection degraded")
            .1;
        assert!(why.contains("shield models fetch --dir"), "{why}");
        assert!(why.contains(&models.display().to_string()), "{why}");
        assert!(
            why.starts_with(
                "image: missing OCR models, document: ok (scanned pages: refused, OCR models \
                 missing), audio: missing whisper-small"
            ),
            "{why}"
        );
        let p = Preflight::run_with(&c, &path, MediaCheck::Settings);
        assert!(p.degraded.is_empty() && p.disabled.is_empty(), "{p:?}");
        // Audio off: only the OCR models are needed.
        let c = cfg(&format!(
            "inbound: {{ media: {{ inspect: {{ models_dir: {models:?}, audio: {{ enabled: false }} }} }} }}\n"
        ));
        match media_problem(&c, MediaCheck::Files) {
            Some(MediaProblem::Degraded(why)) => {
                assert!(why.contains("audio: disabled (refused)"), "{why}");
                assert!(!why.contains("whisper-small.safetensors"), "{why}");
            }
            other => panic!("{other:?}"),
        }
        // Invalid settings disable it whatever the check.
        let mut c = cfg("");
        c.inbound.media.inspect.max_side = 1;
        assert!(matches!(
            media_problem(&c, MediaCheck::Settings),
            Some(MediaProblem::Disabled(_))
        ));
        let c = cfg("inbound: { media: { max_items: 0 } }\n");
        assert!(media_problem(&c, MediaCheck::Files).is_none());
        // With the models installed (CI: SHIELD_MEDIA_MODELS), nothing to report.
        if let Some(m) = std::env::var_os("SHIELD_MEDIA_MODELS") {
            let c = cfg(&format!(
                "inbound: {{ media: {{ inspect: {{ models_dir: {:?} }} }} }}\n",
                std::path::PathBuf::from(m)
            ));
            assert_eq!(media_problem(&c, MediaCheck::Files), None);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A FIFO (or a device) named by the configuration does not block
    /// `shield --check`, the start or a reload: it is fatal before any
    /// loader opens it.
    #[cfg(unix)]
    #[test]
    fn a_fifo_named_by_the_configuration_is_fatal_not_a_hang() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shield.yaml");
        std::fs::write(&path, "x").unwrap();
        let fifo = dir.path().join("canary.txt");
        crate::fsafe::tests::mkfifo(&fifo);
        let c = cfg(&format!(
            "response_dlp: {{ canary: {{ tokens_file: {fifo:?} }} }}\ninbound: {{ media: {{ max_items: 0 }} }}\n"
        ));
        let (tx, rx) = std::sync::mpsc::channel();
        let p2 = path.clone();
        let c2 = c.clone();
        let done =
            crate::fsafe::tests::finishes(std::time::Duration::from_secs(5), &fifo, move || {
                let _ = tx.send(Preflight::run(&c2, &p2));
            });
        assert!(
            done,
            "shield --check blocked on a FIFO named by the configuration"
        );
        let p = rx.recv().unwrap();
        assert_eq!(p.fatal.len(), 1, "{:?}", p.fatal);
        assert!(
            p.fatal[0].starts_with("response_dlp.canary.tokens_file: ")
                && p.fatal[0].contains("FIFO"),
            "{:?}",
            p.fatal
        );
        // The start's variant too.
        let p = Preflight::run_with(&c, &path, MediaCheck::Settings);
        assert_eq!(p.fatal.len(), 1, "{:?}", p.fatal);
        let c = cfg("tls: { cert: /dev/null, key: /dev/zero }\n");
        let p = Preflight::run(&c, &path);
        assert!(
            p.fatal
                .iter()
                .any(|f| f.starts_with("tls.key: /dev/zero is a device")),
            "{:?}",
            p.fatal
        );
    }

    /// `--check` refuses what the start refuses when it builds the
    /// detectors (free-form detector settings).
    #[test]
    fn check_builds_the_detectors_like_the_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shield.yaml");
        std::fs::write(&path, "x").unwrap();
        let c = cfg(
            "inbound: { detectors: { rules: { evasion_bonus: nope } }, media: { max_items: 0 } }\n",
        );
        assert!(shield_detect::register(shield_core::Registry::new(), &c).is_err());
        let p = Preflight::run(&c, &path);
        assert!(
            p.fatal.iter().any(|f| f.starts_with("inbound.detectors: ")),
            "{:?}",
            p.fatal
        );
        assert!(crate::check(&path, &c).is_err());
        let ok = cfg("inbound: { media: { max_items: 0 } }\n");
        assert!(Preflight::run(&ok, &path).fatal.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn world_writable_config_is_fatal_loose_is_a_warning() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp("perm");
        let path = dir.join("shield.yaml");
        std::fs::write(&path, "x").unwrap();
        let c = cfg("");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let p = Preflight::run(&c, &path);
        assert!(p.fatal.is_empty(), "{:?}", p.fatal);
        assert!(p.warnings.iter().any(|w| w.contains("group/other")));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let p = Preflight::run(&c, &path);
        assert!(
            p.fatal.iter().any(|f| f.contains("world-writable")),
            "{:?}",
            p.fatal
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
