//! The configuration file of the running Shield for the admin API's token
//! management and configuration editing (`shield_admin::manage`).
//!
//! It is edited exactly like `shield set` and `shield unset` edit it: the
//! YAML tree of [`ConfigDoc`] (the leading comment block is kept, other
//! comments are not), the settings through the commands' own
//! [`setup::apply_set`] / [`setup::apply_unset`], validated like a load
//! before anything is written, and replaced atomically (temporary file,
//! sync, rename; mode 0600, owner kept). The admin API then runs the
//! ordinary reload, and writes the previous text back when the reload
//! refuses the new one.

use std::path::{Path, PathBuf};

use clap::ValueEnum as _;
use serde_json::json;
use serde_yaml::Value;
use shield_admin::manage::{self, Applied, Change, ChangeError, ConfigFile, Setting};

use crate::setup::{self, ConfigDoc, InputSetting, ModeSetting, OutputSetting, SetCmd, UnsetCmd};

/// The configuration file the running Shield was started with (the one
/// reloads read).
pub struct AdminConfigFile {
    pub path: PathBuf,
}

impl ConfigFile for AdminConfigFile {
    fn read(&self) -> Result<String, String> {
        crate::fsafe::read_to_string_limited(&self.path, crate::fsafe::MAX_CONFIG_BYTES)
            .map_err(|e| format!("{}: {e}", self.path.display()))
    }

    fn apply(&self, text: &str, change: &Change) -> Result<Applied, ChangeError> {
        let mut doc =
            ConfigDoc::from_text(&self.path, text).map_err(|e| ChangeError::Io(e.to_string()))?;
        let mut notes = Vec::new();
        match change {
            Change::Token(t) => manage::apply_token_change(doc.root_mut(), t)?,
            Change::Setting(s) => {
                let mut warnings = Vec::new();
                let msg = apply_setting(&mut doc, &self.path, s, &mut |w| warnings.push(w))
                    .map_err(|e| ChangeError::Invalid(format!("{e:#}")))?;
                notes.push(msg);
                notes.extend(warnings);
            }
        }
        let new = doc.render().map_err(|e| ChangeError::Io(e.to_string()))?;
        crate::fsafe::parse_config(&new).map_err(|e| {
            ChangeError::Invalid(format!(
                "the change would make the configuration invalid; nothing was changed: {e}"
            ))
        })?;
        Ok(Applied { text: new, notes })
    }

    fn write(&self, text: &str) -> Result<(), String> {
        crate::fsafe::stage_private(&self.path, text.as_bytes())
            .and_then(|staged| staged.commit())
            .map_err(|e| format!("{}: {e:#}", self.path.display()))
    }

    fn settings(&self, text: &str) -> Result<serde_json::Value, String> {
        let cfg = crate::fsafe::parse_config(text).map_err(|e| e.to_string())?;
        let mode = match cfg.mode {
            shield_config::Mode::Enforce => "enforce",
            shield_config::Mode::Shadow => "shadow",
        };
        let alerts: Vec<serde_json::Value> = cfg
            .notify
            .targets
            .iter()
            .enumerate()
            .map(|(i, t)| {
                json!({
                    "index": i,
                    "url": manage::url_shape(&t.url),
                    "min_severity": t.min_severity.map(|m| m.as_str()),
                    "format": if t.effective_format() == shield_config::NotifyFormat::Slack {
                        "slack"
                    } else {
                        "json"
                    },
                    "signed": t.secret.is_some(),
                })
            })
            .collect();
        Ok(json!({
            "upstream": manage::redact_userinfo(&cfg.upstream.url),
            "input": setup::input_setting(&cfg),
            "output": setup::output_setting(&cfg),
            "mode": mode,
            "allow": cfg.inbound.ip_allow.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "alerts": alerts,
        }))
    }
}

/// `setting` made by the code of `shield set` / `shield unset`: its
/// message, or why it is refused.
fn apply_setting(
    doc: &mut ConfigDoc,
    path: &Path,
    setting: &Setting,
    warn: &mut dyn FnMut(String),
) -> anyhow::Result<String> {
    let unknown = |v: &str| anyhow::anyhow!("unknown value {v:?}");
    match setting {
        Setting::Upstream(url) => {
            setup::apply_set(doc, path, SetCmd::Upstream { url: url.clone() }, warn)
        }
        Setting::Input(v) => {
            let value = InputSetting::from_str(v, false).map_err(|_| unknown(v))?;
            setup::apply_set(doc, path, SetCmd::Input { value }, warn)
        }
        Setting::Output(v) => {
            let value = OutputSetting::from_str(v, false).map_err(|_| unknown(v))?;
            setup::apply_set(doc, path, SetCmd::Output { value }, warn)
        }
        Setting::Mode(v) => {
            let value = ModeSetting::from_str(v, false).map_err(|_| unknown(v))?;
            setup::apply_set(doc, path, SetCmd::Mode { value }, warn)
        }
        Setting::AllowAdd(cidr) => {
            setup::apply_set(doc, path, SetCmd::Allow { cidr: cidr.clone() }, warn)
        }
        Setting::AllowRemove(cidr) => {
            setup::apply_unset(doc, path, UnsetCmd::Allow { cidr: cidr.clone() }, warn)
        }
        Setting::AlertAdd { url, min_severity } => {
            let min_severity = min_severity
                .as_deref()
                .map(|m| m.parse().map_err(|_| unknown(m)))
                .transpose()?;
            let what = SetCmd::Alert {
                url: url.clone(),
                secret: None,
                min_severity,
            };
            setup::apply_set(doc, path, what, warn)
        }
        Setting::AlertRemove(index) => {
            // The file keeps `$` doubled (literal values); the command
            // takes the URL as typed.
            let url = doc
                .root_mut()
                .get("notify")
                .and_then(|n| n.get("targets"))
                .and_then(Value::as_sequence)
                .and_then(|t| t.get(*index))
                .and_then(|t| t.get("url"))
                .and_then(Value::as_str)
                .map(|u| u.replace("$$", "$"))
                .ok_or_else(|| anyhow::anyhow!("there is no alert target at position {index}"))?;
            setup::apply_unset(doc, path, UnsetCmd::Alert { url }, warn)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use manage::{TokenChange, TokenKind};

    const HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    fn file(text: &str) -> (tempfile::TempDir, AdminConfigFile) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shield.yaml");
        std::fs::write(&path, text).unwrap();
        (dir, AdminConfigFile { path })
    }

    fn base_config() -> String {
        format!(
            "# kept header\nupstream:\n  url: http://127.0.0.1:11434\nauth:\n  required: \
             false\nlisten:\n  admin: 127.0.0.1:9090\nadmin:\n  tokens:\n  - id: root\n    \
             sha256: {HASH}\n"
        )
    }

    #[test]
    fn applies_validates_and_writes_like_shield_set() {
        let (_dir, f) = file(&base_config());
        let text = f.read().unwrap();
        let create = Change::Token(TokenChange::Create {
            kind: TokenKind::Admin,
            id: "ci".into(),
            sha256: HASH.replace('0', "1"),
            role: Some(shield_config::AdminRole::Auditor),
            expires_at: None,
            allowed_ips: vec!["10.0.0.0/8".into()],
            models: None,
        });
        let new = f.apply(&text, &create).unwrap().text;
        assert!(new.starts_with("# kept header\n"), "{new}");
        assert!(
            new.contains("id: ci") && new.contains("role: auditor"),
            "{new}"
        );
        // Nothing is written by `apply`.
        assert_eq!(f.read().unwrap(), text);
        f.write(&new).unwrap();
        assert_eq!(f.read().unwrap(), new);
        let cfg = crate::fsafe::load_config(&f.path)
            .map_err(|e| e.to_string())
            .unwrap();
        assert_eq!(cfg.admin.tokens.len(), 2);

        // A change that makes the file invalid is refused (a bad hash).
        let bad = Change::Token(TokenChange::Create {
            kind: TokenKind::Admin,
            id: "bad".into(),
            sha256: "zz".into(),
            role: None,
            expires_at: None,
            allowed_ips: vec![],
            models: None,
        });
        assert!(matches!(f.apply(&new, &bad), Err(ChangeError::Invalid(_))));
        let missing = Change::Token(TokenChange::Revoke {
            kind: TokenKind::Api,
            id: "nope".into(),
        });
        assert_eq!(f.apply(&new, &missing), Err(ChangeError::NotFound));
    }

    fn set(f: &AdminConfigFile, text: &str, s: Setting) -> Result<Applied, ChangeError> {
        f.apply(text, &Change::Setting(s))
    }

    #[test]
    fn settings_are_made_by_the_commands_code() {
        let (_dir, f) = file(&base_config());
        let mut text = f.read().unwrap();
        for s in [
            Setting::Input("alert".into()),
            Setting::Output("mask-full".into()),
            Setting::Mode("shadow".into()),
            Setting::Upstream("http://10.0.0.5:8000".into()),
            Setting::AllowAdd("10.0.0.0/8".into()),
            Setting::AllowAdd("192.168.1.0/24".into()),
            Setting::AllowRemove("10.0.0.0/8".into()),
        ] {
            let a = set(&f, &text, s.clone()).unwrap_or_else(|e| panic!("{s:?}: {e:?}"));
            assert!(!a.notes.is_empty(), "{s:?}");
            text = a.text;
        }
        let v = f.settings(&text).unwrap();
        assert_eq!(v["input"], "alert");
        assert_eq!(v["output"], "mask-full");
        assert_eq!(v["mode"], "shadow");
        assert_eq!(v["upstream"], "http://10.0.0.5:8000");
        assert_eq!(v["allow"], json!(["192.168.1.0/24"]));
        assert!(text.starts_with("# kept header\n"));

        // The commands' own refusals hold: the last network cannot be
        // removed (that would open the relay), a bad upstream is refused.
        assert!(matches!(
            set(&f, &text, Setting::AllowRemove("192.168.1.0/24".into())),
            Err(ChangeError::Invalid(_))
        ));
        assert!(matches!(
            set(&f, &text, Setting::Upstream("ftp://x".into())),
            Err(ChangeError::Invalid(_))
        ));
        assert!(matches!(
            set(&f, &text, Setting::AlertRemove(0)),
            Err(ChangeError::Invalid(_))
        ));
    }

    /// Alert targets go through the notifier's URL check, also when the
    /// admin API calls from a blocking task of a running runtime.
    #[tokio::test]
    async fn alert_targets_are_vetted_and_removed_by_position() {
        let (_dir, f) = file(&base_config());
        let f = std::sync::Arc::new(f);
        let text = f.read().unwrap();
        let (g, t) = (f.clone(), text.clone());
        let refused = tokio::task::spawn_blocking(move || {
            set(
                &g,
                &t,
                Setting::AlertAdd {
                    url: "http://127.0.0.1:9/hook".into(),
                    min_severity: None,
                },
            )
        })
        .await
        .unwrap();
        // Plain http to loopback is refused by the notifier's policy.
        assert!(
            matches!(refused, Err(ChangeError::Invalid(_))),
            "{refused:?}"
        );

        // A name that does not resolve is saved with a warning (checked
        // again at send time): the check ran its lookup on its own runtime.
        let (g, t) = (f.clone(), text.clone());
        let saved = tokio::task::spawn_blocking(move || {
            set(
                &g,
                &t,
                Setting::AlertAdd {
                    url: "https://shield-test.invalid/hook".into(),
                    min_severity: Some("high".into()),
                },
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert!(saved.text.contains("shield-test.invalid"), "{}", saved.text);
        assert!(
            saved.notes[0].starts_with("alert target added"),
            "{:?}",
            saved.notes
        );

        // A target in the file (as `shield set alert` would write it) is
        // listed shortened and removed by its position.
        let with = text.clone()
            + "notify:\n  targets:\n  - url: https://hooks.example.com/services/T0/B0/x$$y\n    \
               min_severity: high\n";
        let v = f.settings(&with).unwrap();
        assert_eq!(v["alerts"][0]["url"], "https://hooks.example.com/...");
        assert_eq!(v["alerts"][0]["min_severity"], "high");
        let a = set(&f, &with, Setting::AlertRemove(0)).unwrap();
        assert!(!a.text.contains("hooks.example.com"), "{}", a.text);
    }
}
