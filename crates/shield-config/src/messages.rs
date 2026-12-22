//! `messages` section: the texts Shield shows to API clients when it
//! refuses or replaces something (block notices). Error `code` values are
//! never translated: programs match on them.
//!
//! Field names below are a contract: add fields freely, do not rename or
//! remove them.

use serde::{Deserialize, Serialize};

/// Longest configured message or contact line, in characters.
pub const MESSAGES_MAX_CHARS: usize = 500;

/// Client-facing texts (`messages`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessagesConfig {
    /// Language of the built-in texts.
    #[serde(default)]
    pub language: MessageLanguage,
    /// Replaces the built-in text of a blocked request (403
    /// `request_blocked`). It must not say why the request was blocked.
    #[serde(default)]
    pub blocked: Option<String>,
    /// Replaces the built-in text shown instead of a blocked response.
    #[serde(default)]
    pub response_blocked: Option<String>,
    /// Replaces the built-in first sentence of a request refused by
    /// `inbound.dlp` (403 `sensitive_data_blocked`); the kinds that were
    /// found are appended.
    #[serde(default)]
    pub sensitive_data_blocked: Option<String>,
    /// Replaces the built-in text of a request refused, or a response
    /// ended, because an operator halted the service or the caller (403
    /// `service_halted`, kill switch).
    #[serde(default)]
    pub halted: Option<String>,
    /// Replaces the built-in text of an agent request (tools) refused, or
    /// its response ended, because agent traffic is halted (403
    /// `agents_halted`).
    #[serde(default)]
    pub agents_halted: Option<String>,
    /// Appended to every block notice, e.g. where users can ask for help.
    #[serde(default)]
    pub contact: Option<String>,
    /// A streamed OpenAI-shaped response (`/v1/chat/completions`,
    /// `/v1/completions`) that is blocked mid-stream ends with
    /// `finish_reason: "content_filter"`. `true`: the chunk that ends it
    /// also carries the `response_blocked` text as its last piece of
    /// content, so a chat UI shows why the answer stops. `false`
    /// (default): no text, the stream shape of releases without this
    /// setting. Buffered responses, Ollama's native routes and the
    /// Responses API always carry the text.
    #[serde(default)]
    pub stream_notice: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageLanguage {
    #[default]
    En,
    Ko,
}

/// Built-in block notice of a request, English (also the fixed text of
/// releases that had no `messages` section).
pub const BLOCKED_EN: &str = "The request was blocked by the security policy.";
pub const BLOCKED_KO: &str = "보안 정책에 따라 요청이 차단되었습니다.";
/// Built-in text that replaces a blocked response.
pub const RESPONSE_BLOCKED_EN: &str = "The response was blocked by the security policy.";
pub const RESPONSE_BLOCKED_KO: &str = "보안 정책에 따라 응답이 차단되었습니다.";
/// Built-in first sentence of a request refused for sensitive data.
pub const SENSITIVE_DATA_BLOCKED_EN: &str =
    "The request was blocked because it contains sensitive data.";
pub const SENSITIVE_DATA_BLOCKED_KO: &str = "요청에 민감정보가 포함되어 차단되었습니다.";
/// Built-in text of a request refused because the service or the caller
/// is halted (kill switch).
pub const HALTED_EN: &str = "The service has been halted by the operator.";
pub const HALTED_KO: &str = "운영자가 서비스를 긴급 정지했습니다.";
/// Built-in text of an agent request refused because agent traffic is
/// halted.
pub const AGENTS_HALTED_EN: &str =
    "Agent requests (tool use) have been halted by the operator; requests without tools still work.";
pub const AGENTS_HALTED_KO: &str =
    "운영자가 에이전트 요청(도구 사용)을 긴급 정지했습니다. 도구를 쓰지 않는 요청은 계속 사용할 수 있습니다.";

impl MessagesConfig {
    /// Text of a blocked request (configured or built-in, with `contact`).
    pub fn blocked(&self) -> String {
        self.compose(
            self.blocked.as_deref(),
            match self.language {
                MessageLanguage::En => BLOCKED_EN,
                MessageLanguage::Ko => BLOCKED_KO,
            },
        )
    }

    /// Text shown instead of a blocked response (with `contact`).
    pub fn response_blocked(&self) -> String {
        self.compose(
            self.response_blocked.as_deref(),
            match self.language {
                MessageLanguage::En => RESPONSE_BLOCKED_EN,
                MessageLanguage::Ko => RESPONSE_BLOCKED_KO,
            },
        )
    }

    /// Text of a request refused (or a response ended) because the
    /// service or the caller is halted (with `contact`).
    pub fn halted(&self) -> String {
        self.compose(
            self.halted.as_deref(),
            match self.language {
                MessageLanguage::En => HALTED_EN,
                MessageLanguage::Ko => HALTED_KO,
            },
        )
    }

    /// Text of an agent request refused (or its response ended) because
    /// agent traffic is halted (with `contact`).
    pub fn agents_halted(&self) -> String {
        self.compose(
            self.agents_halted.as_deref(),
            match self.language {
                MessageLanguage::En => AGENTS_HALTED_EN,
                MessageLanguage::Ko => AGENTS_HALTED_KO,
            },
        )
    }

    /// Text of a request refused by `inbound.dlp`. `kinds` are
    /// `(kind key, count)` pairs such as `("rrn", 2)`, `("secret", 1)` or
    /// `("keyword", 1)`; they are named in the configured language. With
    /// `contact`.
    pub fn sensitive_data_blocked(&self, kinds: &[(&str, usize)]) -> String {
        let head = self
            .sensitive_data_blocked
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(match self.language {
                MessageLanguage::En => SENSITIVE_DATA_BLOCKED_EN,
                MessageLanguage::Ko => SENSITIVE_DATA_BLOCKED_KO,
            });
        let mut out = head.to_string();
        if !kinds.is_empty() {
            let list: Vec<String> = kinds
                .iter()
                .map(|(kind, n)| match self.language {
                    MessageLanguage::En => format!("{} ({n})", kind_label(kind, self.language)),
                    MessageLanguage::Ko => format!("{} {n}건", kind_label(kind, self.language)),
                })
                .collect();
            match self.language {
                MessageLanguage::En => {
                    out.push_str(" Found: ");
                    out.push_str(&list.join(", "));
                    out.push('.');
                }
                MessageLanguage::Ko => {
                    out.push_str(" (탐지 항목: ");
                    out.push_str(&list.join(", "));
                    out.push(')');
                }
            }
        }
        self.with_contact(out)
    }

    fn compose(&self, configured: Option<&str>, builtin: &str) -> String {
        let text = configured
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(builtin);
        self.with_contact(text.to_string())
    }

    fn with_contact(&self, mut text: String) -> String {
        if let Some(c) = self
            .contact
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty())
        {
            text.push(' ');
            text.push_str(c);
        }
        text
    }
}

/// Name of a sensitive-data kind (`inbound.dlp` kind keys, `secret`,
/// `keyword`) in `lang`; unknown keys are returned as they are.
pub fn kind_label(kind: &str, lang: MessageLanguage) -> &str {
    let (en, ko) = match kind {
        "rrn" => ("resident registration number", "주민등록번호"),
        "phone" => ("phone number", "전화번호"),
        "card" => ("card number", "카드번호"),
        "account" => ("bank account number", "계좌번호"),
        "brn" => ("business registration number", "사업자등록번호"),
        "passport" => ("passport number", "여권번호"),
        "driver_license" => ("driver's licence number", "운전면허번호"),
        "email" => ("e-mail address", "이메일 주소"),
        "address" => ("postal address", "주소"),
        "name" => ("personal name", "성명"),
        "secret" => ("credential or secret key", "인증정보(비밀키·토큰)"),
        "keyword" => ("restricted keyword", "제한 키워드"),
        other => return other,
    };
    match lang {
        MessageLanguage::En => en,
        MessageLanguage::Ko => ko,
    }
}

/// Configuration errors of the `messages` section.
pub(crate) fn validate(cfg: &MessagesConfig, errors: &mut Vec<String>) {
    for (name, value) in [
        ("blocked", &cfg.blocked),
        ("response_blocked", &cfg.response_blocked),
        ("sensitive_data_blocked", &cfg.sensitive_data_blocked),
        ("halted", &cfg.halted),
        ("agents_halted", &cfg.agents_halted),
        ("contact", &cfg.contact),
    ] {
        let Some(v) = value else { continue };
        if v.chars().count() > MESSAGES_MAX_CHARS {
            errors.push(format!(
                "messages.{name} must be at most {MESSAGES_MAX_CHARS} characters"
            ));
        }
        if v.chars().any(char::is_control) {
            errors.push(format!(
                "messages.{name} must not contain control characters (line breaks included)"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(yaml: &str) -> MessagesConfig {
        serde_yaml::from_str(yaml).expect("messages yaml")
    }

    #[test]
    fn defaults_keep_the_original_texts() {
        let m = MessagesConfig::default();
        assert_eq!(parse("{}"), m);
        assert_eq!(m.blocked(), BLOCKED_EN);
        assert_eq!(m.response_blocked(), RESPONSE_BLOCKED_EN);
        assert_eq!(m.sensitive_data_blocked(&[]), SENSITIVE_DATA_BLOCKED_EN);
    }

    #[test]
    fn korean_and_contact() {
        let m = parse("language: ko\ncontact: '문의: 정보보호팀 (내선 1234)'");
        assert_eq!(
            m.blocked(),
            "보안 정책에 따라 요청이 차단되었습니다. 문의: 정보보호팀 (내선 1234)"
        );
        assert_eq!(
            m.response_blocked(),
            "보안 정책에 따라 응답이 차단되었습니다. 문의: 정보보호팀 (내선 1234)"
        );
        assert_eq!(
            m.sensitive_data_blocked(&[("rrn", 2), ("card", 1)]),
            "요청에 민감정보가 포함되어 차단되었습니다. (탐지 항목: 주민등록번호 2건, 카드번호 1건) \
             문의: 정보보호팀 (내선 1234)"
        );
    }

    #[test]
    fn english_kinds_and_overrides() {
        let m = parse("blocked: '  Blocked by ACME policy.  '\nsensitive_data_blocked: 'No personal data, please.'");
        assert_eq!(m.blocked(), "Blocked by ACME policy.");
        assert_eq!(
            m.sensitive_data_blocked(&[("secret", 1), ("custom", 3)]),
            "No personal data, please. Found: credential or secret key (1), custom (3)."
        );
        // An empty override falls back to the built-in text.
        let m = parse("blocked: ''");
        assert_eq!(m.blocked(), BLOCKED_EN);
    }

    #[test]
    fn halt_texts() {
        let m = MessagesConfig::default();
        assert_eq!(m.halted(), HALTED_EN);
        assert_eq!(m.agents_halted(), AGENTS_HALTED_EN);
        let m = parse("language: ko\ncontact: '문의: 내선 1234'\nhalted: '점검 중입니다.'");
        assert_eq!(m.halted(), "점검 중입니다. 문의: 내선 1234");
        assert_eq!(
            m.agents_halted(),
            format!("{AGENTS_HALTED_KO} 문의: 내선 1234")
        );
        let mut e = Vec::new();
        validate(&parse("agents_halted: \"a\\nb\""), &mut e);
        assert!(
            e.iter().any(|m| m.contains("messages.agents_halted")),
            "{e:?}"
        );
    }

    #[test]
    fn limits() {
        let mut e = Vec::new();
        validate(&parse("contact: \"a\\nb\""), &mut e);
        assert!(e.iter().any(|m| m.contains("control characters")), "{e:?}");
        let long = "가".repeat(MESSAGES_MAX_CHARS + 1);
        let mut e = Vec::new();
        validate(
            &MessagesConfig {
                blocked: Some(long),
                ..Default::default()
            },
            &mut e,
        );
        assert!(e.iter().any(|m| m.contains("at most")), "{e:?}");
        let mut e = Vec::new();
        validate(&MessagesConfig::default(), &mut e);
        assert!(e.is_empty());
    }
}
