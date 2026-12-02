//! `guard` section: external guard model (e.g. Llama Guard served by an
//! OpenAI-compatible server, or a classifier behind TEI `/predict`) used as
//! an expensive inbound detector and as a response moderator (D40, D45).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardConfig {
    /// Off by default: needs a guard model endpoint.
    #[serde(default)]
    pub enabled: bool,
}

impl GuardConfig {
    /// Fatal configuration errors for this section.
    pub fn validate(&self) -> Vec<String> {
        Vec::new()
    }

    /// Non-fatal warnings for this section.
    pub fn warnings(&self) -> Vec<String> {
        Vec::new()
    }
}
