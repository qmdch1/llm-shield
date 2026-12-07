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
//!   failures at runtime). Logged as errors and announced as
//!   `system.degraded` events at startup;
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

/// Result of [`Preflight::run`].
#[derive(Debug, Default)]
pub struct Preflight {
    /// Problems that stop Shield from starting.
    pub fatal: Vec<String>,
    /// Optional components that will not be started: (component, reason).
    pub disabled: Vec<(&'static str, String)>,
    /// File ownership / permission warnings (configuration warnings are
    /// [`Config::warnings`]).
    pub warnings: Vec<String>,
}

impl Preflight {
    /// Checks `cfg` (loaded from `config_path`) and the files it names.
    pub fn run(cfg: &Config, config_path: &Path) -> Self {
        let mut p = Self {
            disabled: cfg.disabled_components(),
            ..Self::default()
        };
        p.files(cfg, config_path);
        if let Err(e) = shield_proxy::tls::acceptor(cfg.tls.as_ref()) {
            p.fatal.push(format!("tls: {e}"));
        }
        if cfg.listen.admin.is_some() && !p.is_disabled(ADMIN) {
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
        if let Err(e) = shield_proxy::integrity_prompts(&cfg.integrity_probe) {
            p.disabled.push((
                shield_proxy::INTEGRITY_PROBE,
                format!("{e}; the refusal-integrity probe is disabled (the proxy runs normally)"),
            ));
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
        if let Some(k) = &cfg.history.raw_encryption_key_file {
            if let Err(e) = shield_history::crypto::load_key_file(k) {
                p.fatal
                    .push(format!("history.raw_encryption_key_file: {e}"));
            }
        }
        p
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
