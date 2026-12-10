//! `inbound.dlp` section: personal data, credentials and operator keywords
//! in *requests* (prompts, tool results, attached documents), before they
//! reach the model.
//!
//! This is not attack detection: a match is an employee pasting data that
//! must not go to the model, so it is reported with its kind, never counts
//! as a block-list strike and never raises the risk score.
//!
//! Field names below are a contract: add fields freely, do not rename or
//! remove them.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::schema::{DlpAction, PiiMaskMode};

/// PII kinds accepted as keys of `inbound.dlp.pii` (the same kinds and
/// detectors as `response_dlp.pii`).
pub const PROMPT_DLP_PII_KINDS: &[&str] = &[
    "rrn",
    "phone",
    "card",
    "account",
    "brn",
    "passport",
    "driver_license",
    "email",
    "address",
    "name",
];

/// Most keyword rules, and most terms over all rules together.
pub const PROMPT_DLP_MAX_KEYWORD_RULES: usize = 256;
pub const PROMPT_DLP_MAX_KEYWORD_TERMS: usize = 4096;
/// Longest keyword term, in characters.
pub const PROMPT_DLP_MAX_TERM_CHARS: usize = 128;

/// Request-side data loss prevention (`inbound.dlp`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromptDlpConfig {
    /// Off by default: turning it on changes what users may send.
    #[serde(default)]
    pub enabled: bool,
    /// Action per PII kind (see [`PROMPT_DLP_PII_KINDS`]): `block` refuses
    /// the request and tells the client which kind was found, `redact`
    /// forwards the request with the value masked, `alert` only records
    /// it. Kinds that are not listed are not checked. Default:
    /// `{rrn: block, card: block}`.
    #[serde(default = "d_pii")]
    pub pii: BTreeMap<String, DlpAction>,
    /// How much of a redacted value stays readable.
    #[serde(default)]
    pub pii_mask: PiiMaskMode,
    /// Provider-format credentials (cloud keys, tokens, private keys) and
    /// literal passwords in the request. Default `alert`; `null` = off.
    #[serde(default = "d_secrets")]
    pub secrets: Option<DlpAction>,
    /// Operator keyword lists (project code names, classification marks).
    #[serde(default)]
    pub keywords: Vec<KeywordRule>,
    /// Which messages `block` and `alert` judge: `new` (default) = only
    /// what is new in this request, so text a conversation re-sends on
    /// every turn is judged once; `all` = the whole request every time.
    /// `redact` always rewrites the whole forwarded request.
    #[serde(default)]
    pub scope: PromptDlpScope,
    /// Message roles that are checked. Default `[user, tool]`: what users
    /// type or attach and what tools return. `system` covers the system /
    /// developer prompt (often written by the operator), `assistant` the
    /// model's earlier answers.
    #[serde(default = "d_roles")]
    pub roles: Vec<PromptDlpRole>,
}

impl Default for PromptDlpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            pii: d_pii(),
            pii_mask: PiiMaskMode::default(),
            secrets: d_secrets(),
            keywords: Vec::new(),
            scope: PromptDlpScope::default(),
            roles: d_roles(),
        }
    }
}

impl PromptDlpConfig {
    /// Enabled with at least one check configured.
    pub fn active(&self) -> bool {
        self.enabled
            && (!self.pii.is_empty() || self.secrets.is_some() || !self.keywords.is_empty())
    }

    /// Some configured check rewrites the forwarded request.
    pub fn redacts(&self) -> bool {
        self.active()
            && (self.pii.values().any(|a| *a == DlpAction::Redact)
                || self.secrets == Some(DlpAction::Redact)
                || self.keywords.iter().any(|k| k.action == DlpAction::Redact))
    }
}

/// One keyword list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeywordRule {
    /// Rule id shown in events (`dlp.keyword.<id>`): 1..=64 characters of
    /// `[a-z0-9_.-]`.
    pub id: String,
    /// Terms, matched case-insensitively after Unicode normalisation
    /// (NFKC), anywhere in the text.
    pub terms: Vec<String>,
    /// `alert` (default), `block`, or `redact` (the term is replaced by
    /// asterisks in the forwarded request).
    #[serde(default = "d_alert")]
    pub action: DlpAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptDlpScope {
    /// Only content that is new in this request.
    #[default]
    New,
    /// Every checked message of the request, on every request.
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptDlpRole {
    /// User messages, completion prompts, embedding input, attached
    /// images / audio / files.
    User,
    /// Tool results.
    Tool,
    /// System and developer messages (and `instructions`).
    System,
    /// Assistant messages re-sent by the client.
    Assistant,
}

fn d_pii() -> BTreeMap<String, DlpAction> {
    BTreeMap::from([
        ("rrn".to_string(), DlpAction::Block),
        ("card".to_string(), DlpAction::Block),
    ])
}
fn d_secrets() -> Option<DlpAction> {
    Some(DlpAction::Alert)
}
fn d_roles() -> Vec<PromptDlpRole> {
    vec![PromptDlpRole::User, PromptDlpRole::Tool]
}
fn d_alert() -> DlpAction {
    DlpAction::Alert
}

/// Configuration errors of `inbound.dlp`.
pub(crate) fn validate(cfg: &PromptDlpConfig, errors: &mut Vec<String>) {
    for kind in cfg.pii.keys() {
        if !PROMPT_DLP_PII_KINDS.contains(&kind.as_str()) {
            errors.push(format!(
                "inbound.dlp.pii: unknown kind {kind:?} (known: {})",
                PROMPT_DLP_PII_KINDS.join(", ")
            ));
        }
    }
    if cfg.enabled && cfg.roles.is_empty() {
        errors.push(
            "inbound.dlp.roles must list at least one role (user, tool, system, assistant)".into(),
        );
    }
    if cfg.keywords.len() > PROMPT_DLP_MAX_KEYWORD_RULES {
        errors.push(format!(
            "inbound.dlp.keywords: at most {PROMPT_DLP_MAX_KEYWORD_RULES} rules"
        ));
    }
    let mut ids: Vec<&str> = Vec::new();
    let mut terms = 0usize;
    for (i, rule) in cfg.keywords.iter().enumerate() {
        let at = format!("inbound.dlp.keywords[{i}]");
        let id_ok = !rule.id.is_empty()
            && rule.id.len() <= 64
            && rule
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b));
        if !id_ok {
            errors.push(format!(
                "{at}.id must be 1..=64 characters of [a-z0-9_.-], got {:?}",
                rule.id
            ));
        }
        if ids.contains(&rule.id.as_str()) {
            errors.push(format!("{at}.id: duplicate rule id {:?}", rule.id));
        }
        ids.push(&rule.id);
        if rule.terms.is_empty() {
            errors.push(format!("{at}.terms must not be empty"));
        }
        for t in &rule.terms {
            let chars = t.trim().chars().count();
            if !(2..=PROMPT_DLP_MAX_TERM_CHARS).contains(&chars) || t.chars().any(char::is_control)
            {
                errors.push(format!(
                    "{at}.terms: a term must be 2..={PROMPT_DLP_MAX_TERM_CHARS} characters \
                     without control characters"
                ));
            }
        }
        terms += rule.terms.len();
    }
    if terms > PROMPT_DLP_MAX_KEYWORD_TERMS {
        errors.push(format!(
            "inbound.dlp.keywords: at most {PROMPT_DLP_MAX_KEYWORD_TERMS} terms in total, got {terms}"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(yaml: &str) -> PromptDlpConfig {
        serde_yaml::from_str(yaml).expect("dlp yaml")
    }

    fn errors(cfg: &PromptDlpConfig) -> Vec<String> {
        let mut e = Vec::new();
        validate(cfg, &mut e);
        e
    }

    #[test]
    fn defaults_are_off() {
        let c = PromptDlpConfig::default();
        assert_eq!(parse("{}"), c);
        assert!(!c.enabled && !c.active() && !c.redacts());
        assert_eq!(c.pii.get("rrn"), Some(&DlpAction::Block));
        assert_eq!(c.pii.get("card"), Some(&DlpAction::Block));
        assert_eq!(c.secrets, Some(DlpAction::Alert));
        assert_eq!(c.scope, PromptDlpScope::New);
        assert_eq!(c.roles, [PromptDlpRole::User, PromptDlpRole::Tool]);
        assert!(errors(&c).is_empty());
    }

    #[test]
    fn active_and_redacts() {
        let c = parse("enabled: true");
        assert!(c.active() && !c.redacts());
        let c = parse("enabled: true\npii: { phone: redact }");
        assert!(c.redacts());
        let c = parse("enabled: true\npii: {}\nsecrets: null");
        assert!(!c.active());
        let c = parse(
            "enabled: true\npii: {}\nsecrets: null\nkeywords: [ { id: mark, terms: ['대외비'], action: redact } ]",
        );
        assert!(c.active() && c.redacts());
        // Off: nothing is rewritten whatever the actions say.
        let c = parse("pii: { phone: redact }");
        assert!(!c.redacts());
    }

    #[test]
    fn invalid_sections_are_reported() {
        let c = parse(
            "enabled: true\nroles: []\npii: { ssn: block }\nkeywords:\n  - { id: 'Bad Id', terms: ['ab'] }\n  - { id: ok, terms: [] }\n  - { id: ok, terms: ['x'] }\n",
        );
        let e = errors(&c).join("\n");
        for want in [
            "unknown kind \"ssn\"",
            "inbound.dlp.roles",
            "keywords[0].id",
            "keywords[1].terms must not be empty",
            "duplicate rule id",
            "a term must be",
        ] {
            assert!(e.contains(want), "missing {want:?} in:\n{e}");
        }
    }
}
