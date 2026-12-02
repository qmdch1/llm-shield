//! `egress` section: forward proxy for outbound traffic of the LLM host
//! (docs/02 section 3, defenses D76–D80, D119). Owned by the egress guard.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressDefault {
    #[default]
    Deny,
    Allow,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressConfig {
    #[serde(default)]
    pub default: EgressDefault,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default = "d_true")]
    pub require_request_context: bool,
    #[serde(default)]
    pub dns_guard: DnsGuardConfig,
}

impl Default for EgressConfig {
    fn default() -> Self {
        Self {
            default: EgressDefault::Deny,
            allow: Vec::new(),
            require_request_context: true,
            dns_guard: DnsGuardConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsGuardConfig {
    #[serde(default = "d_label_len")]
    pub max_label_len: usize,
}

impl Default for DnsGuardConfig {
    fn default() -> Self {
        Self {
            max_label_len: d_label_len(),
        }
    }
}

fn d_label_len() -> usize {
    50
}

fn d_true() -> bool {
    true
}

impl EgressConfig {
    /// Fatal configuration errors for this section.
    pub fn validate(&self) -> Vec<String> {
        Vec::new()
    }

    /// Non-fatal warnings for this section.
    pub fn warnings(&self) -> Vec<String> {
        Vec::new()
    }
}
