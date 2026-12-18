//! The configuration file of the running Shield for the admin API's token
//! management (`shield_admin::manage`).
//!
//! It is edited exactly like `shield set` edits it: the YAML tree of
//! [`ConfigDoc`] (the leading comment block is kept, other comments are
//! not), validated like a load before anything is written, and replaced
//! atomically (temporary file, sync, rename; mode 0600, owner kept). The
//! admin API then runs the ordinary reload, and writes the previous text
//! back when the reload refuses the new one.

use std::path::PathBuf;

use shield_admin::manage::{self, Change, ChangeError, ConfigFile};

use crate::setup::ConfigDoc;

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

    fn apply(&self, text: &str, change: &Change) -> Result<String, ChangeError> {
        let mut doc =
            ConfigDoc::from_text(&self.path, text).map_err(|e| ChangeError::Io(e.to_string()))?;
        match change {
            Change::Token(t) => manage::apply_token_change(doc.root_mut(), t)?,
        }
        let new = doc.render().map_err(|e| ChangeError::Io(e.to_string()))?;
        crate::fsafe::parse_config(&new).map_err(|e| {
            ChangeError::Invalid(format!(
                "the change would make the configuration invalid; nothing was changed: {e}"
            ))
        })?;
        Ok(new)
    }

    fn write(&self, text: &str) -> Result<(), String> {
        crate::fsafe::stage_private(&self.path, text.as_bytes())
            .and_then(|staged| staged.commit())
            .map_err(|e| format!("{}: {e:#}", self.path.display()))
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
             false\nlisten:\n  admin: 127.0.0.1:9090\nadmin:\n  tokens:\n  - id: root\n    sha256: {HASH}\n"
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
        let new = f.apply(&text, &create).unwrap();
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
}
