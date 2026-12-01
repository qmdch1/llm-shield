//! Endpoint-specific request validation and text extraction.

use serde_json::{Map, Value};
use shield_config::{InboundConfig, SystemRolePolicy, UnknownFieldsPolicy};
use shield_core::{Category, Stage};

use crate::error::ApiError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endpoint {
    ChatCompletions,
    Completions,
    Embeddings,
    Models,
}

impl Endpoint {
    pub fn from_path(path: &str) -> Option<Self> {
        Some(match path {
            "/v1/chat/completions" => Endpoint::ChatCompletions,
            "/v1/completions" => Endpoint::Completions,
            "/v1/embeddings" => Endpoint::Embeddings,
            "/v1/models" => Endpoint::Models,
            _ => return None,
        })
    }

    pub fn method(&self) -> axum::http::Method {
        match self {
            Endpoint::Models => axum::http::Method::GET,
            _ => axum::http::Method::POST,
        }
    }

    pub fn generates_text(&self) -> bool {
        matches!(self, Endpoint::ChatCompletions | Endpoint::Completions)
    }

    fn known_fields(&self) -> &'static [&'static str] {
        match self {
            Endpoint::ChatCompletions => CHAT_FIELDS,
            Endpoint::Completions => COMPLETION_FIELDS,
            Endpoint::Embeddings => EMBEDDING_FIELDS,
            Endpoint::Models => &[],
        }
    }
}

const CHAT_FIELDS: &[&str] = &[
    "model",
    "messages",
    "stream",
    "stream_options",
    "max_tokens",
    "max_completion_tokens",
    "temperature",
    "top_p",
    "n",
    "stop",
    "presence_penalty",
    "frequency_penalty",
    "logit_bias",
    "logprobs",
    "top_logprobs",
    "user",
    "seed",
    "tools",
    "tool_choice",
    "parallel_tool_calls",
    "response_format",
    "functions",
    "function_call",
    "metadata",
    "store",
    "reasoning_effort",
    "service_tier",
    "top_k",
    "min_p",
    "repetition_penalty",
];

const COMPLETION_FIELDS: &[&str] = &[
    "model",
    "prompt",
    "suffix",
    "max_tokens",
    "temperature",
    "top_p",
    "n",
    "stream",
    "stream_options",
    "logprobs",
    "echo",
    "stop",
    "presence_penalty",
    "frequency_penalty",
    "best_of",
    "logit_bias",
    "user",
    "seed",
    "top_k",
    "min_p",
    "repetition_penalty",
];

const EMBEDDING_FIELDS: &[&str] = &["model", "input", "encoding_format", "dimensions", "user"];

const MESSAGE_FIELDS: &[&str] = &[
    "role",
    "content",
    "name",
    "tool_calls",
    "tool_call_id",
    "function_call",
    "refusal",
    "reasoning_content",
];

const ROLES: &[&str] = &[
    "system",
    "developer",
    "user",
    "assistant",
    "tool",
    "function",
];

/// A piece of client text to run detectors on.
#[derive(Debug, Clone)]
pub struct Segment {
    pub stage: Stage,
    pub role: Option<String>,
    pub index: usize,
    pub text: String,
}

/// A validated request ready to forward.
#[derive(Debug)]
pub struct Prepared {
    pub body: Map<String, Value>,
    pub model: Option<String>,
    pub stream: bool,
    pub segments: Vec<Segment>,
}

/// A validation failure. `client` is returned to the caller; category /
/// rule_id go into the security event.
#[derive(Debug)]
pub struct Rejection {
    pub code: &'static str,
    pub message: String,
    pub category: Category,
    pub rule_id: &'static str,
}

impl Rejection {
    pub fn into_error(self) -> ApiError {
        ApiError::bad_request(self.code, self.message)
    }
}

fn reject(
    code: &'static str,
    rule_id: &'static str,
    category: Category,
    msg: impl Into<String>,
) -> Rejection {
    Rejection {
        code,
        message: msg.into(),
        category,
        rule_id,
    }
}

fn protocol(rule_id: &'static str, msg: impl Into<String>) -> Rejection {
    reject("invalid_request", rule_id, Category::ProtocolViolation, msg)
}

/// Validates and normalizes a parsed JSON body for the endpoint.
pub fn prepare(
    endpoint: Endpoint,
    body: Value,
    cfg: &InboundConfig,
) -> Result<Prepared, Rejection> {
    let Value::Object(mut body) = body else {
        return Err(protocol(
            "body_not_object",
            "Request body must be a JSON object.",
        ));
    };

    // Unknown top-level fields.
    let known = endpoint.known_fields();
    let unknown: Vec<String> = body
        .keys()
        .filter(|k| !known.contains(&k.as_str()))
        .cloned()
        .collect();
    if !unknown.is_empty() {
        match cfg.unknown_fields {
            UnknownFieldsPolicy::Reject => {
                return Err(reject(
                    "unknown_parameter",
                    "unknown_field",
                    Category::ParamPolicy,
                    format!("Unrecognized request argument: {}", unknown[0]),
                ))
            }
            UnknownFieldsPolicy::Strip => {
                for k in &unknown {
                    body.remove(k);
                }
            }
            UnknownFieldsPolicy::Allow => {}
        }
    }

    // Denied parameters (present with a non-null/non-false value).
    for p in &cfg.params.deny {
        if let Some(v) = body.get(p) {
            if !matches!(v, Value::Null | Value::Bool(false)) {
                return Err(reject(
                    "parameter_not_allowed",
                    "denied_parameter",
                    Category::ParamPolicy,
                    format!("Parameter '{p}' is not allowed."),
                ));
            }
            body.remove(p);
        }
    }

    let model = match body.get("model") {
        Some(Value::String(m)) if !m.is_empty() && m.len() <= 256 => Some(m.clone()),
        _ => {
            return Err(protocol(
                "invalid_model",
                "'model' must be a non-empty string.",
            ))
        }
    };

    let stream = match body.get("stream") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(protocol("invalid_stream", "'stream' must be a boolean.")),
    };

    if endpoint.generates_text() {
        apply_generation_limits(&mut body, cfg)?;
    }

    let segments = match endpoint {
        Endpoint::ChatCompletions => chat_segments(&mut body, cfg)?,
        Endpoint::Completions => string_or_strings(&body, "prompt")?,
        Endpoint::Embeddings => string_or_strings(&body, "input")?,
        Endpoint::Models => Vec::new(),
    };

    let chars: usize = segments.iter().map(|s| s.text.chars().count()).sum();
    // Heuristic: ~2 chars per token across Korean/English text.
    if chars.div_ceil(2) > cfg.max_input_tokens {
        return Err(reject(
            "context_length_exceeded",
            "max_input_tokens",
            Category::ResourceAbuse,
            "Input is too long.",
        ));
    }

    Ok(Prepared {
        body,
        model,
        stream,
        segments,
    })
}

fn apply_generation_limits(
    body: &mut Map<String, Value>,
    cfg: &InboundConfig,
) -> Result<(), Rejection> {
    let cap = cfg.params.max_tokens_cap;
    let mut any = false;
    for key in ["max_tokens", "max_completion_tokens"] {
        match body.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::Number(n)) => {
                let v = n.as_u64().ok_or_else(|| {
                    protocol(
                        "invalid_max_tokens",
                        format!("'{key}' must be a positive integer."),
                    )
                })?;
                any = true;
                if v > cap {
                    body.insert(key.to_string(), Value::from(cap));
                }
            }
            Some(_) => {
                return Err(protocol(
                    "invalid_max_tokens",
                    format!("'{key}' must be a positive integer."),
                ))
            }
        }
    }
    if !any {
        body.insert("max_tokens".into(), Value::from(cap));
    }
    for key in ["n", "best_of"] {
        if let Some(v) = body.get(key) {
            match v.as_u64() {
                Some(n) if n >= 1 && n <= cfg.params.max_n => {}
                None if v.is_null() => {}
                _ => {
                    return Err(reject(
                        "parameter_not_allowed",
                        "n_limit",
                        Category::ParamPolicy,
                        format!("'{key}' must be between 1 and {}.", cfg.params.max_n),
                    ))
                }
            }
        }
    }
    Ok(())
}

fn chat_segments(
    body: &mut Map<String, Value>,
    cfg: &InboundConfig,
) -> Result<Vec<Segment>, Rejection> {
    let Some(Value::Array(messages)) = body.get_mut("messages") else {
        return Err(protocol("invalid_messages", "'messages' must be an array."));
    };
    if messages.is_empty() {
        return Err(protocol(
            "invalid_messages",
            "'messages' must not be empty.",
        ));
    }
    if messages.len() > cfg.max_messages {
        return Err(reject(
            "too_many_messages",
            "max_messages",
            Category::ResourceAbuse,
            format!("Too many messages (max {}).", cfg.max_messages),
        ));
    }

    // System role policy.
    let is_system = |m: &Value| {
        matches!(
            m.get("role").and_then(Value::as_str),
            Some("system") | Some("developer")
        )
    };
    match cfg.client_system_role {
        SystemRolePolicy::Allow => {}
        SystemRolePolicy::Reject => {
            if messages.iter().any(is_system) {
                return Err(reject(
                    "system_role_not_allowed",
                    "client_system_role",
                    Category::ParamPolicy,
                    "Client-supplied system messages are not allowed.",
                ));
            }
        }
        SystemRolePolicy::Replace => {
            messages.retain(|m| !is_system(m));
            let prompt = cfg.system_prompt.clone().unwrap_or_default();
            messages.insert(0, serde_json::json!({"role": "system", "content": prompt}));
        }
    }

    let mut segments = Vec::new();
    for (index, msg) in messages.iter().enumerate() {
        let Value::Object(m) = msg else {
            return Err(protocol(
                "invalid_message",
                "Each message must be an object.",
            ));
        };
        if cfg.unknown_fields == UnknownFieldsPolicy::Reject {
            if let Some(k) = m.keys().find(|k| !MESSAGE_FIELDS.contains(&k.as_str())) {
                return Err(reject(
                    "unknown_parameter",
                    "unknown_message_field",
                    Category::ParamPolicy,
                    format!("Unrecognized message field: {k}"),
                ));
            }
        }
        let role = match m.get("role") {
            Some(Value::String(r)) if ROLES.contains(&r.as_str()) => r.clone(),
            _ => return Err(protocol("invalid_role", "Invalid message role.")),
        };
        // Injected system prompt from `replace` policy is trusted: skip.
        if index == 0 && cfg.client_system_role == SystemRolePolicy::Replace {
            continue;
        }
        let stage = match role.as_str() {
            "tool" | "function" => Stage::ToolResult,
            _ => Stage::RequestPrompt,
        };
        let text = match m.get("content") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(Value::Array(parts)) => {
                let mut out = String::new();
                for p in parts {
                    match (p.get("type").and_then(Value::as_str), p.get("text")) {
                        (Some("text"), Some(Value::String(t))) => {
                            if !out.is_empty() {
                                out.push('\n');
                            }
                            out.push_str(t);
                        }
                        _ => {
                            return Err(reject(
                                "unsupported_content",
                                "unsupported_content_part",
                                Category::ProtocolViolation,
                                "Only text content parts are supported.",
                            ))
                        }
                    }
                }
                out
            }
            Some(_) => return Err(protocol("invalid_content", "Invalid message content.")),
        };
        if !text.is_empty() {
            segments.push(Segment {
                stage,
                role: Some(role),
                index,
                text,
            });
        }
    }
    Ok(segments)
}

fn string_or_strings(body: &Map<String, Value>, key: &str) -> Result<Vec<Segment>, Rejection> {
    let bad = || Rejection {
        code: "invalid_request",
        message: format!("'{key}' must be a string or an array of strings."),
        category: Category::ProtocolViolation,
        rule_id: "invalid_input",
    };
    let seg = |index, text: &str| Segment {
        stage: Stage::RequestPrompt,
        role: None,
        index,
        text: text.to_string(),
    };
    match body.get(key) {
        Some(Value::String(s)) => Ok(vec![seg(0, s)]),
        Some(Value::Array(items)) if !items.is_empty() => items
            .iter()
            .enumerate()
            .map(|(i, v)| v.as_str().map(|s| seg(i, s)).ok_or_else(bad))
            .collect(),
        _ => Err(bad()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cfg() -> InboundConfig {
        InboundConfig::default()
    }

    #[test]
    fn chat_ok_and_max_tokens_clamped() {
        let p = prepare(
            Endpoint::ChatCompletions,
            json!({"model":"m","messages":[{"role":"user","content":"hi"}],"max_tokens":999999}),
            &cfg(),
        )
        .unwrap();
        assert_eq!(p.body["max_tokens"], 4096);
        assert_eq!(p.segments.len(), 1);
        let p = prepare(
            Endpoint::ChatCompletions,
            json!({"model":"m","messages":[{"role":"tool","content":"x","tool_call_id":"1"}]}),
            &cfg(),
        )
        .unwrap();
        assert_eq!(p.body["max_tokens"], 4096);
        assert_eq!(p.segments[0].stage, Stage::ToolResult);
    }

    #[test]
    fn denied_and_unknown() {
        let e = prepare(
            Endpoint::ChatCompletions,
            json!({"model":"m","messages":[{"role":"user","content":"hi"}],"logprobs":true}),
            &cfg(),
        )
        .unwrap_err();
        assert_eq!(e.rule_id, "denied_parameter");
        let e = prepare(
            Endpoint::ChatCompletions,
            json!({"model":"m","messages":[{"role":"user","content":"hi"}],"grammar":"x"}),
            &cfg(),
        )
        .unwrap_err();
        assert_eq!(e.rule_id, "unknown_field");
    }

    #[test]
    fn system_role_policies() {
        let body = json!({"model":"m","messages":[{"role":"system","content":"evil"},{"role":"user","content":"hi"}]});
        let mut c = cfg();
        c.client_system_role = SystemRolePolicy::Reject;
        assert!(prepare(Endpoint::ChatCompletions, body.clone(), &c).is_err());
        c.client_system_role = SystemRolePolicy::Replace;
        c.system_prompt = Some("policy".into());
        let p = prepare(Endpoint::ChatCompletions, body, &c).unwrap();
        let msgs = p.body["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0]["content"], "policy");
        assert_eq!(p.segments.len(), 1);
    }

    #[test]
    fn too_many_messages() {
        let mut c = cfg();
        c.max_messages = 1;
        let e = prepare(
            Endpoint::ChatCompletions,
            json!({"model":"m","messages":[{"role":"user","content":"a"},{"role":"user","content":"b"}]}),
            &c,
        )
        .unwrap_err();
        assert_eq!(e.rule_id, "max_messages");
    }

    #[test]
    fn embeddings_input() {
        let p = prepare(
            Endpoint::Embeddings,
            json!({"model":"e","input":["a","b"]}),
            &cfg(),
        )
        .unwrap();
        assert_eq!(p.segments.len(), 2);
        assert!(prepare(
            Endpoint::Embeddings,
            json!({"model":"e","input":[1,2]}),
            &cfg()
        )
        .is_err());
    }
}
