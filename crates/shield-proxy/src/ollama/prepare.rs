//! Native request policy and translation into the OpenAI request shape.
//!
//! The native body is checked for what only Ollama has (server-owned
//! fields, `options`, `keep_alive`, `images`), then translated into an
//! OpenAI chat / embeddings body that goes through
//! [`crate::request::prepare_with`] unchanged: segments, tool names, token
//! estimates, limits, system-role policy, schema caps and tool definition
//! checks are exactly those of `/v1`. The translation is inspected and
//! never forwarded; the native body is forwarded, changed only where the
//! policy stripped or clamped something (plus the system prompt under
//! `client_system_role: replace` and cleaned / decoy tool definitions).
//!
//! | native | translation |
//! |---|---|
//! | `messages[].content` / `thinking` / `tool_name` / `tool_call_id` | `content` / `reasoning_content` / `name` / `tool_call_id` |
//! | `messages[].tool_calls[].function.arguments` (object) | JSON string |
//! | `messages[].images`, `images` | validated media (not text) |
//! | `system`, `prompt`, `suffix` (`/api/generate`) | system message, user message (prompt and suffix parts) |
//! | `tools` | `tools` (the cleaned list is forwarded) |
//! | `format` (`"json"` / schema) | `response_format` (size-capped, inspected) |
//! | `options.num_predict`, sampling options, `stop`, `seed` | `max_tokens`, sampling parameters, `stop`, `seed` |
//! | `input` / `prompt` (embeddings) | `input` |

use bytes::Bytes;
use serde::ser::{Serialize, SerializeMap, Serializer};
use serde_json::{json, Map, Value};
use shield_config::{
    field_matches, InboundConfig, ServerOwnedAction, SystemRolePolicy, UnknownFieldsPolicy,
};
use shield_core::{Category, Stage};

use super::Route;
use crate::media::{self, Carrier, Loc, MediaSet};
use crate::request::{
    check_schema_size, is_token, prepare_with, protocol, reject, server_owned_rejection,
    shadows_known, too_many_input_items, Limits, Prepared, Rejection, Segment, MAX_INPUT_ITEMS,
    MAX_STRIPPED_NAMES, REQUEST_PARAM_ROLE,
};

const CHAT_FIELDS: &[&str] = &[
    "model",
    "messages",
    "tools",
    "format",
    "options",
    "stream",
    "keep_alive",
    "think",
    "logprobs",
    "top_logprobs",
    "truncate",
    "shift",
];
const GENERATE_FIELDS: &[&str] = &[
    "model",
    "prompt",
    "suffix",
    "images",
    "system",
    "format",
    "options",
    "stream",
    "raw",
    "keep_alive",
    "think",
    "logprobs",
    "top_logprobs",
    "truncate",
    "shift",
];
const EMBED_FIELDS: &[&str] = &[
    "model",
    "input",
    "truncate",
    "options",
    "keep_alive",
    "dimensions",
];
const EMBEDDINGS_FIELDS: &[&str] = &["model", "prompt", "options", "keep_alive"];
/// Every top-level request field of the native routes, plus the
/// server-owned `template` / `context`: Ollama's Go decoder folds a key
/// that differs only by case (or `K` / `ſ`) onto them, so such a key is
/// never forwarded, on any route and under any `unknown_fields`.
const NATIVE_NAMES: &[&str] = &[
    "model",
    "messages",
    "tools",
    "format",
    "options",
    "stream",
    "keep_alive",
    "think",
    "logprobs",
    "top_logprobs",
    "truncate",
    "shift",
    "prompt",
    "suffix",
    "images",
    "system",
    "raw",
    "input",
    "dimensions",
    "template",
    "context",
];
const MESSAGE_FIELDS: &[&str] = &[
    "role",
    "content",
    "images",
    "tool_calls",
    "thinking",
    "tool_name",
    "tool_call_id",
];
const TOOL_CALL_FIELDS: &[&str] = &["id", "type", "function"];
const FUNCTION_FIELDS: &[&str] = &["name", "arguments", "index"];

/// Sampling options: (native name, min, max, OpenAI name in the
/// translation). Bounds match the `/v1` ones where both exist.
const SAMPLING: &[(&str, f64, f64, Option<&str>)] = &[
    ("temperature", 0.0, 5.0, Some("temperature")),
    ("top_p", 0.0, 1.0, Some("top_p")),
    ("min_p", 0.0, 1.0, Some("min_p")),
    ("top_k", -1.0, 100_000.0, Some("top_k")),
    ("presence_penalty", -2.0, 2.0, Some("presence_penalty")),
    ("frequency_penalty", -2.0, 2.0, Some("frequency_penalty")),
    ("repeat_penalty", 0.0, 10.0, Some("repetition_penalty")),
    ("typical_p", 0.0, 1.0, None),
    ("tfs_z", 0.0, 10.0, None),
    ("repeat_last_n", -1.0, 1_048_576.0, None),
    ("mirostat", 0.0, 2.0, None),
    ("mirostat_tau", 0.0, 100.0, None),
    ("mirostat_eta", 0.0, 10.0, None),
    ("num_keep", -1.0, 1_048_576.0, None),
];
const OPTION_BOOLS: &[&str] = &["penalize_newline"];
/// Load-time / hardware options: a client must not reload the model with
/// other GPU, thread or memory settings.
const RUNTIME_OPTIONS: &[&str] = &[
    "num_gpu",
    "main_gpu",
    "num_thread",
    "num_batch",
    "num_gqa",
    "use_mmap",
    "use_mlock",
    "numa",
    "low_vram",
    "f16_kv",
    "vocab_only",
    "logits_all",
    "embedding_only",
    "rope_frequency_base",
    "rope_frequency_scale",
];
const MAX_STOP: usize = 16;
/// Tool calls of one message (the `/v1` bound, checked there again).
const MAX_MESSAGE_TOOL_CALLS: usize = 128;
/// Prompt fields rewritten whole by `shield_detect::neutralize_request`
/// whatever the route (an extra of that name is rewritten there).
const PROMPT_NATIVE: &[&str] = &[
    "messages",
    "prompt",
    "suffix",
    "input",
    "instructions",
    "system",
    "tools",
    "functions",
    "prediction",
    "documents",
];

/// An `options` key Shield knows (sampling, runtime, length, `stop`).
fn known_option(k: &str) -> bool {
    SAMPLING.iter().any(|s| s.0 == k)
        || OPTION_BOOLS.contains(&k)
        || RUNTIME_OPTIONS.contains(&k)
        || matches!(k, "num_ctx" | "num_predict" | "seed" | "stop")
}

impl Route {
    fn known_fields(self) -> &'static [&'static str] {
        match self {
            Route::Chat => CHAT_FIELDS,
            Route::Generate => GENERATE_FIELDS,
            Route::Embed => EMBED_FIELDS,
            Route::Embeddings => EMBEDDINGS_FIELDS,
            _ => &[],
        }
    }
}

/// The native body of a prepared Ollama request.
#[derive(Debug)]
pub(crate) struct NativeRequest {
    route: Route,
    body: Map<String, Value>,
    /// `body` differs from the client's bytes.
    modified: bool,
}

impl NativeRequest {
    /// The image at `msg` / `idx` (see [`crate::media::Loc::Ollama`]), to
    /// read and replace it. Marks the body modified (it will be replaced).
    pub(crate) fn image_mut(&mut self, msg: Option<usize>, idx: usize) -> Option<&mut Value> {
        self.modified = true;
        let images = match msg {
            Some(i) => self.body.get_mut("messages")?.get_mut(i)?,
            None => return self.body.get_mut("images")?.get_mut(idx),
        };
        images.get_mut("images")?.get_mut(idx)
    }

    /// The bytes to forward: the client's bytes when nothing changed, else
    /// the native body re-serialized, with the tool definitions of the
    /// inspected translation (cleaned, plus the decoy tool) on `/api/chat`.
    pub(crate) fn body_bytes(
        &self,
        original: &Bytes,
        translated: &Map<String, Value>,
    ) -> serde_json::Result<Bytes> {
        let tools = translated
            .get("tools")
            .filter(|t| self.route == Route::Chat && self.body.get("tools") != Some(*t));
        if !self.modified && tools.is_none() {
            return Ok(original.clone());
        }
        serde_json::to_vec(&WithTools {
            body: &self.body,
            tools,
        })
        .map(Bytes::from)
    }

    /// Neutralizes special tokens in the client text of the native body
    /// (`special_token.action: neutralize`, see
    /// [`shield_detect::neutralize_request`]): `messages[]` (assistant turns
    /// keep their reasoning / tool markers), `prompt`, `suffix`, a client
    /// `system`, embeddings `input` / `prompt` and `tools`. `model`,
    /// `format`, `options` (`stop` must keep matching), `images` and
    /// `keep_alive` are not prompt text. Under `client_system_role:
    /// replace` the system prompt Shield set (message 0 of `/api/chat`,
    /// `system` of `/api/generate`) is left alone. `raw` prompts are
    /// neutralized too: clients that send pre-templated prompts need
    /// `special_token.action: alert`. Returns the number of tokens
    /// rewritten.
    /// The native body for the request-side DLP rewrite
    /// (`crate::prompt_dlp`): the body, the leading messages and the
    /// top-level fields Shield wrote itself (never rewritten). Call
    /// [`NativeRequest::mark_modified`] when it changed.
    pub(crate) fn dlp_target(
        &mut self,
        system_replaced: bool,
    ) -> (&mut Map<String, Value>, usize, &'static [&'static str]) {
        let (messages, fields): (usize, &'static [&'static str]) =
            match (self.route, system_replaced) {
                (Route::Chat, true) => (1, &[]),
                (Route::Generate, true) => (0, &["system"]),
                _ => (0, &[]),
            };
        (&mut self.body, messages, fields)
    }

    /// The body was rewritten: forward it re-serialized.
    pub(crate) fn mark_modified(&mut self) {
        self.modified = true;
    }

    pub(crate) fn neutralize(&mut self, system_replaced: bool) -> usize {
        let (messages, fields): (usize, &[&str]) = match (self.route, system_replaced) {
            (Route::Chat, true) => (1, &[]),
            (Route::Generate, true) => (0, &["system"]),
            _ => (0, &[]),
        };
        let mut n = shield_detect::neutralize_request_except(&mut self.body, messages, fields);
        // What the body keeps outside the known shape (`params.allow_extra`,
        // `unknown_fields: allow`): top-level extras and unknown options.
        let known = self.route.known_fields();
        let mut extra = crate::request::neutralize_entries(&mut self.body, |k| {
            known.contains(&k) || PROMPT_NATIVE.contains(&k)
        });
        if let Some(Value::Object(o)) = self.body.get_mut("options") {
            extra |= crate::request::neutralize_entries(o, known_option);
        }
        n += usize::from(extra);
        if n > 0 {
            self.modified = true;
        }
        n
    }
}

/// Serializes `body` with `tools` replaced (without copying the body).
struct WithTools<'a> {
    body: &'a Map<String, Value>,
    tools: Option<&'a Value>,
}

impl Serialize for WithTools<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(None)?;
        for (k, v) in self.body {
            match (k.as_str(), self.tools) {
                ("tools", Some(t)) => m.serialize_entry(k, t)?,
                _ => m.serialize_entry(k, v)?,
            }
        }
        if let (Some(t), false) = (self.tools, self.body.contains_key("tools")) {
            m.serialize_entry("tools", t)?;
        }
        m.end()
    }
}

/// What the native policy changed along the way.
struct St<'a> {
    cfg: &'a InboundConfig,
    server: Vec<String>,
    unknown: Vec<String>,
    modified: bool,
    media: MediaSet,
    /// Strings of unknown options kept under `unknown_fields: allow`.
    extra_text: String,
}

fn note(list: &mut Vec<String>, name: &str) {
    let n: String = name.chars().take(80).collect();
    if list.len() < MAX_STRIPPED_NAMES && !list.contains(&n) {
        list.push(n);
    }
}

impl St<'_> {
    /// A field the client must not set: stripped (reported as `shown`) or
    /// 400 per `server_owned_action`.
    fn server_owned(
        &mut self,
        obj: &mut Map<String, Value>,
        key: &str,
        shown: &str,
    ) -> Result<(), Rejection> {
        match self.cfg.server_owned_action {
            ServerOwnedAction::Reject => Err(server_owned_rejection(shown)),
            ServerOwnedAction::Strip => {
                obj.remove(key);
                note(&mut self.server, shown);
                self.modified = true;
                Ok(())
            }
        }
    }

    /// Removes keys Ollama's Go decoder would read as one of `known`
    /// ([`shadows_known`]), noting them as stripped unknown fields.
    fn strip_shadows(&mut self, obj: &mut Map<String, Value>, known: &[&str], what: &str) {
        let shadows: Vec<String> = obj
            .keys()
            .filter(|k| shadows_known(k, known))
            .cloned()
            .collect();
        for k in shadows {
            obj.remove(&k);
            let name = if what.is_empty() {
                k
            } else {
                format!("{what}.{k}")
            };
            note(&mut self.unknown, &name);
            self.modified = true;
        }
    }

    /// Unknown keys of a nested native object, per `unknown_fields`. Under
    /// `allow`, keys that shadow an allowed one are still removed.
    fn enforce(
        &mut self,
        obj: &mut Map<String, Value>,
        allowed: &[&str],
        what: &str,
    ) -> Result<(), Rejection> {
        match self.cfg.unknown_fields {
            UnknownFieldsPolicy::Allow => {
                self.strip_shadows(obj, allowed, what);
                Ok(())
            }
            UnknownFieldsPolicy::Reject => {
                match obj.keys().find(|k| !allowed.contains(&k.as_str())) {
                    Some(k) => Err(reject(
                        "unknown_parameter",
                        "unknown_nested_field",
                        Category::ParamPolicy,
                        format!("Unrecognized field in {what}: {k}"),
                    )),
                    None => Ok(()),
                }
            }
            UnknownFieldsPolicy::Strip => {
                let unknown: Vec<String> = obj
                    .keys()
                    .filter(|k| !allowed.contains(&k.as_str()))
                    .cloned()
                    .collect();
                for k in unknown {
                    obj.remove(&k);
                    note(&mut self.unknown, &format!("{what}.{k}"));
                    self.modified = true;
                }
                Ok(())
            }
        }
    }
}

/// Validates an Ollama native request and prepares it like the `/v1`
/// endpoint it maps to (see the module docs).
pub(crate) fn prepare(
    route: Route,
    body: Value,
    cfg: &InboundConfig,
    limits: Limits,
) -> Result<Prepared, Rejection> {
    let Value::Object(mut b) = body else {
        return Err(protocol(
            "body_not_object",
            "Request body must be a JSON object.",
        ));
    };
    let role_policy = limits.client_system_role;
    let mut st = St {
        cfg,
        server: Vec::new(),
        unknown: Vec::new(),
        modified: false,
        media: MediaSet::default(),
        extra_text: String::new(),
    };

    // 1. Server-owned fields: the configured list, the prompt template,
    // token-array context (cannot be inspected), raw mode and keep_alive
    // unless allowed.
    let owned: Vec<String> = b
        .keys()
        .filter(|k| k.as_str() == "template" || field_matches(&cfg.server_owned_fields, k))
        .cloned()
        .collect();
    for k in owned {
        st.server_owned(&mut b, &k, &k)?;
    }
    match b.get("context") {
        None => {}
        Some(Value::Array(a)) if a.is_empty() => {
            b.remove("context");
            st.modified = true;
        }
        Some(Value::Null) => {
            b.remove("context");
            st.modified = true;
        }
        Some(_) => st.server_owned(&mut b, "context", "context")?,
    }
    if b.get("raw") == Some(&Value::Bool(true))
        && (route != Route::Generate
            || !cfg.ollama.allow_raw
            || role_policy == SystemRolePolicy::Replace)
    {
        st.server_owned(&mut b, "raw", "raw")?;
    }
    keep_alive(&mut b, &mut st)?;

    // 2. Unknown top-level fields.
    let known = route.known_fields();
    let unknown: Vec<String> = b
        .keys()
        .filter(|k| !known.contains(&k.as_str()) && !field_matches(&cfg.params.allow_extra, k))
        .cloned()
        .collect();
    match cfg.unknown_fields {
        UnknownFieldsPolicy::Reject => {
            if let Some(k) = unknown.first() {
                return Err(reject(
                    "unknown_parameter",
                    "unknown_field",
                    Category::ParamPolicy,
                    format!("Unrecognized request argument: {k} (inbound.unknown_fields: reject)."),
                ));
            }
        }
        UnknownFieldsPolicy::Strip => {
            for k in &unknown {
                b.remove(k);
                note(&mut st.unknown, k);
                st.modified = true;
            }
        }
        UnknownFieldsPolicy::Allow => {}
    }
    // What is left besides known fields (`allow`, `params.allow_extra`)
    // must not be read by Ollama as a known or server-owned field.
    st.strip_shadows(&mut b, NATIVE_NAMES, "");

    // 3. Denied parameters, by their native names (the translation checks
    // the OpenAI names again).
    for p in cfg.params.deny.iter().chain(&limits.extra_deny) {
        let set =
            |v: Option<&Value>| v.is_some_and(|v| !matches!(v, Value::Null | Value::Bool(false)));
        if set(b.get(p)) || set(b.get("options").and_then(|o| o.get(p))) {
            return Err(reject(
                "parameter_not_allowed",
                "denied_parameter",
                Category::ParamPolicy,
                format!("Parameter '{p}' is not allowed (inbound.params.deny)."),
            ));
        }
    }

    // 4. The translation.
    let mut tr = Map::new();
    if let Some(m) = b.get("model") {
        tr.insert("model".into(), m.clone());
    }
    options(&mut b, route, &limits, &mut st, &mut tr)?;
    let stream = match b.get("stream") {
        None | Some(Value::Null) => route.generates(),
        Some(Value::Bool(s)) => *s,
        Some(_) => return Err(protocol("invalid_stream", "'stream' must be a boolean.")),
    };
    match route {
        Route::Chat => chat(&mut b, &mut st, &mut tr)?,
        Route::Generate => generate(&b, &mut st, &mut tr)?,
        Route::Embed => {
            // The batch bound of `/v1/embeddings`, before the batch is
            // copied into the translation.
            if let Some(Value::Array(a)) = b.get("input") {
                if a.len() > MAX_INPUT_ITEMS {
                    return Err(too_many_input_items("input", a.len()));
                }
            }
            tr.insert(
                "input".into(),
                b.get("input").cloned().unwrap_or(Value::Null),
            );
            match b.get("dimensions") {
                None | Some(Value::Null) => {}
                Some(v) if v.as_u64().is_some_and(|n| (1..=65_536).contains(&n)) => {}
                Some(_) => {
                    return Err(protocol(
                        "invalid_parameter_value",
                        "'dimensions' must be an integer between 1 and 65536.",
                    ))
                }
            }
        }
        Route::Embeddings => match b.get("prompt") {
            Some(Value::String(s)) => {
                tr.insert("input".into(), Value::String(s.clone()));
            }
            _ => return Err(protocol("invalid_input", "'prompt' must be a string.")),
        },
        _ => return Err(protocol("invalid_request", "Unsupported route.")),
    }
    if route.generates() {
        generation_extras(&b, cfg, &mut tr)?;
        tr.insert("stream".into(), Value::Bool(stream));
    }
    for key in ["truncate", "shift"] {
        if !matches!(b.get(key), None | Some(Value::Null) | Some(Value::Bool(_))) {
            return Err(protocol(
                "invalid_parameter_value",
                format!("'{key}' must be a boolean."),
            ));
        }
    }
    // What is left outside the known fields (`unknown_fields: allow`,
    // `params.allow_extra`) is forwarded natively: it goes into the
    // translation and is handled like on `/v1` (inspected, validated when
    // it is a `/v1` field), except where the translation already holds a
    // field of that name (`messages` of `/api/generate`, `input` of
    // `/api/embeddings`, ...): that one is what the translation inspects
    // in its place, so the extra is inspected as a request parameter.
    for (k, v) in b.iter() {
        if known.contains(&k.as_str()) {
            continue;
        }
        if tr.contains_key(k) {
            crate::request::collect_text_and_keys(&json!({ k.as_str(): v }), &mut st.extra_text);
        } else {
            tr.insert(k.clone(), v.clone());
        }
    }

    let mut p = prepare_with(route.endpoint(), Value::Object(tr), cfg, limits)?;

    // 5. What the translation changed and must also change natively.
    if role_policy == SystemRolePolicy::Replace {
        let prompt = cfg.system_prompt.clone().unwrap_or_default();
        match route {
            Route::Chat => {
                if let Some(Value::Array(msgs)) = b.get_mut("messages") {
                    // Images of removed system messages are not forwarded
                    // (not inspected either); the others move with their
                    // message (the translation moved the same way).
                    let system = |m: &Value| {
                        matches!(
                            m.get("role").and_then(Value::as_str),
                            Some("system") | Some("developer")
                        )
                    };
                    let mut new_index = Vec::with_capacity(msgs.len());
                    let mut kept = 0usize;
                    for m in msgs.iter() {
                        new_index.push((!system(m)).then(|| {
                            kept += 1;
                            kept
                        }));
                    }
                    st.media.items.retain_mut(|it| match it.loc {
                        Loc::Ollama { msg: Some(i), idx } => {
                            match new_index.get(i).copied().flatten() {
                                Some(n) => {
                                    it.loc = Loc::Ollama { msg: Some(n), idx };
                                    it.carrier.index = n;
                                    true
                                }
                                None => false,
                            }
                        }
                        _ => true,
                    });
                    st.media.bytes = st.media.items.iter().map(|i| i.bytes).sum();
                    msgs.retain(|m| {
                        !matches!(
                            m.get("role").and_then(Value::as_str),
                            Some("system") | Some("developer")
                        )
                    });
                    msgs.insert(0, json!({"role": "system", "content": prompt}));
                } else {
                    b.insert(
                        "messages".into(),
                        json!([{"role": "system", "content": prompt}]),
                    );
                }
                st.modified = true;
            }
            Route::Generate => {
                b.insert("system".into(), Value::String(prompt));
                st.modified = true;
            }
            _ => {}
        }
    }

    p.stream = stream;
    // `/api/generate` images belong to the user message (the last one of
    // the translation).
    let last = p
        .body
        .get("messages")
        .and_then(Value::as_array)
        .map_or(0, |m| m.len().saturating_sub(1));
    for it in &mut st.media.items {
        if let Loc::Ollama { msg: None, .. } = it.loc {
            it.carrier.index = last;
        }
    }
    p.media = st.media;
    let mut server = st.server;
    for f in std::mem::take(&mut p.stripped_server_fields) {
        note(&mut server, &f);
    }
    p.stripped_server_fields = server;
    let mut unknown = st.unknown;
    for f in std::mem::take(&mut p.stripped_fields) {
        note(&mut unknown, &f);
    }
    p.stripped_fields = unknown;
    if !st.extra_text.is_empty() {
        p.segments.push(Segment {
            stage: Stage::RequestPrompt,
            role: Some(REQUEST_PARAM_ROLE.to_string()),
            index: 0,
            text: st.extra_text,
        });
    }
    p.native = Some(NativeRequest {
        route,
        body: b,
        modified: st.modified,
    });
    Ok(p)
}

/// `keep_alive`: server-owned unless `inbound.ollama.max_keep_alive_s` is
/// set; then positive durations are accepted (clamped), `0` / negative
/// (unload now / keep forever) stay server-owned.
fn keep_alive(b: &mut Map<String, Value>, st: &mut St<'_>) -> Result<(), Rejection> {
    let Some(v) = b.get("keep_alive") else {
        return Ok(());
    };
    if v.is_null() {
        return Ok(());
    }
    let max = st.cfg.ollama.max_keep_alive_s;
    if max == 0 {
        return st.server_owned(b, "keep_alive", "keep_alive");
    }
    let secs = parse_keep_alive(v).ok_or_else(|| {
        protocol(
            "invalid_parameter_value",
            "'keep_alive' must be a duration such as \"5m\" or a number of seconds.",
        )
    })?;
    if secs <= 0.0 {
        return st.server_owned(b, "keep_alive", "keep_alive");
    }
    if secs > max as f64 {
        b.insert("keep_alive".into(), Value::from(max));
        st.modified = true;
    }
    Ok(())
}

/// Seconds of an Ollama `keep_alive`: a number (seconds) or a Go duration
/// string (`"5m"`, `"1h30m"`, `"-1m"`, `"300"`).
pub(crate) fn parse_keep_alive(v: &Value) -> Option<f64> {
    let secs = match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => {
            let s = s.trim();
            s.parse::<f64>().ok().or_else(|| parse_go_duration(s))
        }
        _ => None,
    }?;
    secs.is_finite().then_some(secs)
}

fn parse_go_duration(s: &str) -> Option<f64> {
    let (neg, mut rest) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    if rest.is_empty() {
        return None;
    }
    let mut total = 0.0;
    while !rest.is_empty() {
        let num_end = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        if num_end == 0 {
            return None;
        }
        let n: f64 = rest[..num_end].parse().ok()?;
        rest = &rest[num_end..];
        let unit_end = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        let mult = match &rest[..unit_end] {
            "ns" => 1e-9,
            "us" | "\u{b5}s" | "\u{3bc}s" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            _ => return None,
        };
        total += n * mult;
        rest = &rest[unit_end..];
    }
    Some(if neg { -total } else { total })
}

/// `options`: runtime options are server-owned, `num_ctx` and
/// `num_predict` are clamped, sampling options are range-checked and
/// mapped into the translation, unknown options follow `unknown_fields`.
fn options(
    b: &mut Map<String, Value>,
    route: Route,
    limits: &Limits,
    st: &mut St<'_>,
    tr: &mut Map<String, Value>,
) -> Result<(), Rejection> {
    let cap = limits.max_tokens_cap;
    let insert = route.generates() && st.cfg.params.insert_max_tokens;
    let o = match b.get_mut("options") {
        None | Some(Value::Null) => {
            if insert {
                b.insert("options".into(), json!({ "num_predict": cap }));
                tr.insert("max_tokens".into(), Value::from(cap));
                st.modified = true;
            }
            return Ok(());
        }
        Some(Value::Object(o)) => o,
        Some(_) => {
            return Err(protocol(
                "invalid_parameter_value",
                "'options' must be an object.",
            ))
        }
    };
    let bad = |k: &str, what: &str| {
        protocol(
            "invalid_parameter_value",
            format!("'options.{k}' must be {what}."),
        )
    };
    let keys: Vec<String> = o.keys().cloned().collect();
    let mut predict_set = false;
    for k in keys {
        let v = o[&k].clone();
        if v.is_null() {
            continue;
        }
        if RUNTIME_OPTIONS.contains(&k.as_str()) {
            st.server_owned(o, &k, &format!("options.{k}"))?;
            continue;
        }
        match k.as_str() {
            "num_ctx" => {
                let max = st.cfg.ollama.max_num_ctx;
                if max == 0 {
                    st.server_owned(o, &k, "options.num_ctx")?;
                    continue;
                }
                let n = v
                    .as_u64()
                    .filter(|n| *n >= 1)
                    .ok_or_else(|| bad(&k, "a positive integer"))?;
                if n > max {
                    o.insert(k.clone(), Value::from(max));
                    st.modified = true;
                }
            }
            "num_predict" => {
                let n = v
                    .as_i64()
                    .filter(|n| *n >= -2)
                    .ok_or_else(|| bad(&k, "an integer (-1 or -2: no limit)"))?;
                if n >= 0 {
                    let n = n.unsigned_abs();
                    let n = if n > cap {
                        o.insert(k.clone(), Value::from(cap));
                        st.modified = true;
                        cap
                    } else {
                        n
                    };
                    predict_set = true;
                    if route.generates() {
                        tr.insert("max_tokens".into(), Value::from(n));
                    }
                }
            }
            "seed" => {
                if v.as_i64().is_none() {
                    return Err(bad(&k, "a 64-bit integer"));
                }
                if route.generates() {
                    tr.insert("seed".into(), v);
                }
            }
            "stop" => {
                let ok = match &v {
                    Value::String(_) => true,
                    Value::Array(a) => a.len() <= MAX_STOP && a.iter().all(Value::is_string),
                    _ => false,
                };
                if !ok {
                    return Err(bad(&k, &format!("a string or up to {MAX_STOP} strings")));
                }
                // Checked (length) and inspected by the translation.
                if route.generates() {
                    tr.insert("stop".into(), v);
                } else {
                    super::collect_text(&v, &mut st.extra_text);
                }
            }
            _ => {
                if let Some(&(_, lo, hi, openai)) = SAMPLING.iter().find(|s| s.0 == k) {
                    let ok = v
                        .as_f64()
                        .is_some_and(|f| f.is_finite() && (lo..=hi).contains(&f));
                    if !ok {
                        return Err(bad(&k, &format!("a number between {lo} and {hi}")));
                    }
                    if let (Some(name), true) = (openai, route.generates()) {
                        tr.insert(name.into(), v);
                    }
                } else if OPTION_BOOLS.contains(&k.as_str()) {
                    if !v.is_boolean() {
                        return Err(bad(&k, "a boolean"));
                    }
                } else {
                    match st.cfg.unknown_fields {
                        UnknownFieldsPolicy::Reject => {
                            return Err(reject(
                                "unknown_parameter",
                                "unknown_nested_field",
                                Category::ParamPolicy,
                                format!("Unrecognized field in options: {k}"),
                            ))
                        }
                        UnknownFieldsPolicy::Strip => {
                            o.remove(&k);
                            note(&mut st.unknown, &format!("options.{k}"));
                            st.modified = true;
                        }
                        UnknownFieldsPolicy::Allow => {
                            super::collect_text(&v, &mut st.extra_text);
                        }
                    }
                }
            }
        }
    }
    if insert && !predict_set {
        o.insert("num_predict".into(), Value::from(cap));
        tr.insert("max_tokens".into(), Value::from(cap));
        st.modified = true;
    }
    Ok(())
}

/// `images` of a message (`msg`) / generate request (`None`): base64
/// images collected for inspection, carried by `carrier`.
fn images(
    v: Option<&Value>,
    st: &mut St<'_>,
    what: &str,
    carrier: &Carrier,
    msg: Option<usize>,
) -> Result<(), Rejection> {
    match v {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Array(a)) => {
            for (i, x) in a.iter().enumerate() {
                let Value::String(s) = x else {
                    return Err(protocol(
                        "invalid_content",
                        format!("'{what}' must be an array of base64 strings."),
                    ));
                };
                media::raw_image(
                    s,
                    &st.cfg.media,
                    &mut st.media,
                    &format!("{what}[{i}]"),
                    carrier,
                    Loc::Ollama { msg, idx: i },
                )?;
            }
            Ok(())
        }
        Some(_) => Err(protocol(
            "invalid_content",
            format!("'{what}' must be an array of base64 strings."),
        )),
    }
}

fn opt_string<'a>(
    o: &'a Map<String, Value>,
    key: &str,
    what: &str,
) -> Result<Option<&'a str>, Rejection> {
    match o.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(protocol(
            "invalid_parameter_value",
            format!("'{what}' must be a string."),
        )),
    }
}

/// `/api/chat` messages and tools.
fn chat(
    b: &mut Map<String, Value>,
    st: &mut St<'_>,
    tr: &mut Map<String, Value>,
) -> Result<(), Rejection> {
    let allow = st.cfg.unknown_fields == UnknownFieldsPolicy::Allow;
    let mut out = Vec::new();
    match b.get_mut("messages") {
        None | Some(Value::Null) => {}
        // `inbound.max_messages` and the tool calls of one message are
        // enforced before the translation copies anything: a body of tiny
        // messages must not be translated whole first.
        Some(Value::Array(msgs)) if msgs.len() > st.cfg.max_messages => {
            return Err(reject(
                "too_many_messages",
                "max_messages",
                Category::ResourceAbuse,
                format!(
                    "Too many messages: {} (the limit is {}: inbound.max_messages).",
                    msgs.len(),
                    st.cfg.max_messages
                ),
            ))
        }
        Some(Value::Array(msgs)) => {
            out.reserve(msgs.len());
            for (i, m) in msgs.iter_mut().enumerate() {
                let Value::Object(m) = m else {
                    return Err(protocol(
                        "invalid_message",
                        "Each message must be an object.",
                    ));
                };
                st.enforce(m, MESSAGE_FIELDS, "messages[]")?;
                let mut t = Map::new();
                if let Some(r) = m.get("role") {
                    t.insert("role".into(), r.clone());
                }
                if let Some(c) = opt_string(m, "content", "messages[].content")? {
                    t.insert("content".into(), Value::String(c.to_string()));
                }
                if let Some(s) = opt_string(m, "thinking", "messages[].thinking")? {
                    t.insert("reasoning_content".into(), Value::String(s.to_string()));
                }
                if let Some(s) = opt_string(m, "tool_name", "messages[].tool_name")? {
                    t.insert("name".into(), Value::String(s.to_string()));
                }
                if let Some(id) = m.get("tool_call_id").filter(|v| !v.is_null()) {
                    t.insert("tool_call_id".into(), id.clone());
                }
                let role = m.get("role").and_then(Value::as_str).unwrap_or("user");
                let carrier = Carrier {
                    index: i,
                    stage: if matches!(role, "tool" | "function") {
                        Stage::ToolResult
                    } else {
                        Stage::RequestPrompt
                    },
                    role: role.to_string(),
                };
                images(
                    m.get("images"),
                    st,
                    &format!("messages[{i}].images"),
                    &carrier,
                    Some(i),
                )?;
                if let Some(calls) = tool_calls(m, i, st)? {
                    t.insert("tool_calls".into(), calls);
                }
                if allow {
                    for (k, v) in m.iter() {
                        if !MESSAGE_FIELDS.contains(&k.as_str()) {
                            t.insert(k.clone(), v.clone());
                        }
                    }
                }
                out.push(Value::Object(t));
            }
        }
        Some(_) => return Err(protocol("invalid_messages", "'messages' must be an array.")),
    }
    // No messages: a model load request (nothing to inspect).
    if out.is_empty() {
        out.push(json!({"role": "user", "content": ""}));
    }
    tr.insert("messages".into(), Value::Array(out));
    if let Some(t) = b.get("tools") {
        tr.insert("tools".into(), t.clone());
    }
    Ok(())
}

/// Native tool calls of a message, as OpenAI tool calls (arguments as a
/// JSON string; a missing id gets a placeholder).
fn tool_calls(
    m: &mut Map<String, Value>,
    msg: usize,
    st: &mut St<'_>,
) -> Result<Option<Value>, Rejection> {
    let bad = |what: &str| protocol("invalid_tool_calls", format!("'{what}' is invalid."));
    let allow = st.cfg.unknown_fields == UnknownFieldsPolicy::Allow;
    let calls = match m.get_mut("tool_calls") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Array(calls)) if calls.len() <= MAX_MESSAGE_TOOL_CALLS => calls,
        Some(_) => return Err(bad("tool_calls")),
    };
    let mut out = Vec::with_capacity(calls.len());
    for (j, c) in calls.iter_mut().enumerate() {
        let Value::Object(c) = c else {
            return Err(bad("tool_calls[]"));
        };
        st.enforce(c, TOOL_CALL_FIELDS, "tool_calls[]")?;
        if !matches!(c.get("type"), None | Some(Value::Null))
            && c.get("type").and_then(Value::as_str) != Some("function")
        {
            return Err(bad("tool_calls[].type"));
        }
        let id = match c.get("id") {
            None | Some(Value::Null) => Value::String(format!("call_{msg}_{j}")),
            Some(v) => v.clone(),
        };
        let Some(Value::Object(f)) = c.get_mut("function") else {
            return Err(bad("tool_calls[].function"));
        };
        st.enforce(f, FUNCTION_FIELDS, "tool_calls[].function")?;
        let args = match f.get("arguments") {
            None | Some(Value::Null) => "{}".to_string(),
            Some(Value::String(s)) => s.clone(),
            Some(v @ (Value::Object(_) | Value::Array(_))) => v.to_string(),
            Some(_) => return Err(bad("tool_calls[].function.arguments")),
        };
        let mut func = json!({
            "name": f.get("name").cloned().unwrap_or(Value::Null),
            "arguments": args,
        });
        let mut call = json!({"id": id, "type": "function"});
        if allow {
            for (k, v) in f.iter() {
                if !FUNCTION_FIELDS.contains(&k.as_str()) {
                    func[k] = v.clone();
                }
            }
            for (k, v) in c.iter() {
                if !TOOL_CALL_FIELDS.contains(&k.as_str()) {
                    call[k] = v.clone();
                }
            }
        }
        call["function"] = func;
        out.push(call);
    }
    Ok(Some(Value::Array(out)))
}

/// `/api/generate`: `system`, `prompt`, `suffix`, `images`.
fn generate(
    b: &Map<String, Value>,
    st: &mut St<'_>,
    tr: &mut Map<String, Value>,
) -> Result<(), Rejection> {
    let system = opt_string(b, "system", "system")?;
    let prompt = opt_string(b, "prompt", "prompt")?.unwrap_or("");
    let suffix = opt_string(b, "suffix", "suffix")?;
    let carrier = Carrier {
        index: 0,
        stage: Stage::RequestPrompt,
        role: "user".into(),
    };
    images(b.get("images"), st, "images", &carrier, None)?;
    let mut msgs = Vec::new();
    if let Some(s) = system {
        msgs.push(json!({"role": "system", "content": s}));
    }
    let content = match suffix {
        Some(sfx) => json!([
            {"type": "text", "text": prompt},
            {"type": "text", "text": sfx},
        ]),
        None => Value::String(prompt.to_string()),
    };
    msgs.push(json!({"role": "user", "content": content}));
    tr.insert("messages".into(), Value::Array(msgs));
    Ok(())
}

/// `format`, `think`, `logprobs` / `top_logprobs` of chat and generate.
fn generation_extras(
    b: &Map<String, Value>,
    cfg: &InboundConfig,
    tr: &mut Map<String, Value>,
) -> Result<(), Rejection> {
    match b.get("format") {
        None | Some(Value::Null) => {}
        Some(Value::String(s)) if s.is_empty() => {}
        Some(Value::String(s)) if s == "json" => {
            tr.insert("response_format".into(), json!({"type": "json_object"}));
        }
        Some(schema @ Value::Object(_)) => {
            check_schema_size(schema, cfg, "format")?;
            tr.insert(
                "response_format".into(),
                json!({"type": "json_schema", "json_schema": {"name": "format", "schema": schema}}),
            );
        }
        Some(_) => {
            return Err(protocol(
                "invalid_response_format",
                "'format' must be \"json\" or a JSON schema object.",
            ))
        }
    }
    match b.get("think") {
        None | Some(Value::Null) | Some(Value::Bool(_)) => {}
        Some(Value::String(s)) if is_token(s) => {}
        Some(_) => {
            return Err(protocol(
                "invalid_parameter_value",
                "'think' must be a boolean or a level such as \"high\".",
            ))
        }
    }
    for key in ["logprobs", "top_logprobs"] {
        if let Some(v) = b.get(key).filter(|v| !v.is_null()) {
            tr.insert(key.into(), v.clone());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> InboundConfig {
        InboundConfig::default()
    }

    fn prep(route: Route, body: Value) -> Result<Prepared, Rejection> {
        let c = cfg();
        let l = Limits::from_config(&c);
        prepare(route, body, &c, l)
    }

    /// `inbound.max_messages`, the tool calls of a message and the
    /// embeddings batch bound are enforced before the translation copies
    /// anything (the last message's invalid content is never reached).
    #[test]
    fn batches_are_bounded_before_translation() {
        let max = cfg().max_messages;
        let mut msgs: Vec<Value> = (0..=max)
            .map(|_| json!({"role": "user", "content": "a"}))
            .collect();
        msgs[max] = json!({"role": "user", "content": 5});
        let e = prep(Route::Chat, json!({"model": "m", "messages": msgs})).unwrap_err();
        assert_eq!(e.rule_id, "max_messages");
        let ok: Vec<Value> = (0..max)
            .map(|_| json!({"role": "user", "content": "a"}))
            .collect();
        assert!(prep(Route::Chat, json!({"model": "m", "messages": ok})).is_ok());

        let call = json!({"function": {"name": "f", "arguments": {}}});
        let many = json!({"model": "m", "messages": [
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": "", "tool_calls": vec![call.clone(); 129]}]});
        assert_eq!(
            prep(Route::Chat, many).unwrap_err().rule_id,
            "invalid_tool_calls"
        );

        let e = prep(
            Route::Embed,
            json!({"model": "m", "input": vec![Value::from("a"); 1_000_000]}),
        )
        .unwrap_err();
        assert_eq!(e.rule_id, "max_input_items");
        assert!(prep(
            Route::Embed,
            json!({"model": "m", "input": vec![Value::from("a"); MAX_INPUT_ITEMS]})
        )
        .is_ok());
        // `/api/embeddings` and `/api/generate` take one prompt string.
        let batch = json!({"model": "m", "prompt": vec![Value::from("a"); 3]});
        assert!(prep(Route::Embeddings, batch.clone()).is_err());
        assert!(prep(Route::Generate, batch).is_err());
    }

    fn native(p: &Prepared) -> &Map<String, Value> {
        &p.native.as_ref().unwrap().body
    }

    /// Images are collected with the message that carries them (its index
    /// in the translation, stage and role), and follow it when the system
    /// prompt is replaced (images of removed system messages are dropped).
    #[test]
    fn images_are_collected_with_their_message() {
        let locs = |p: &Prepared| {
            p.media
                .items
                .iter()
                .map(|i| (i.loc, i.carrier.index, i.carrier.stage))
                .collect::<Vec<_>>()
        };
        let body = json!({"model":"m","messages":[
            {"role":"system","content":"s","images":["AAAA"]},
            {"role":"developer","content":"d"},
            {"role":"user","content":"b","images":["AAAA","BBBB"]},
            {"role":"tool","content":"t","images":["CCCC"]}]});
        let p = prep(Route::Chat, body.clone()).unwrap();
        let ol = |m: usize, idx: usize| Loc::Ollama { msg: Some(m), idx };
        assert_eq!(
            locs(&p),
            [
                (ol(0, 0), 0, Stage::RequestPrompt),
                (ol(2, 0), 2, Stage::RequestPrompt),
                (ol(2, 1), 2, Stage::RequestPrompt),
                (ol(3, 0), 3, Stage::ToolResult),
            ]
        );
        let mut c = cfg();
        c.client_system_role = SystemRolePolicy::Replace;
        c.system_prompt = Some("P".into());
        let l = Limits::from_config(&c);
        let p = prepare(Route::Chat, body, &c, l).unwrap();
        assert_eq!(
            locs(&p),
            [
                (ol(1, 0), 1, Stage::RequestPrompt),
                (ol(1, 1), 1, Stage::RequestPrompt),
                (ol(2, 0), 2, Stage::ToolResult),
            ]
        );
        assert_eq!(native(&p)["messages"][1]["images"][1], "BBBB");
        assert_eq!(p.body["messages"][1]["content"], "b");
        // `/api/generate`: the user message (after the system message).
        let p = prep(
            Route::Generate,
            json!({"model":"m","system":"s","prompt":"x","images":["AAAA"]}),
        )
        .unwrap();
        assert_eq!(
            locs(&p),
            [(Loc::Ollama { msg: None, idx: 0 }, 1, Stage::RequestPrompt)]
        );
    }

    #[test]
    fn keep_alive_parsing() {
        for (v, want) in [
            (json!(300), Some(300.0)),
            (json!("5m"), Some(300.0)),
            (json!("1h30m"), Some(5400.0)),
            (json!("-1m"), Some(-60.0)),
            (json!("-1"), Some(-1.0)),
            (json!("0"), Some(0.0)),
            (json!("10x"), None),
            (json!("m"), None),
            (json!(true), None),
        ] {
            assert_eq!(parse_keep_alive(&v), want, "{v}");
        }
    }

    #[test]
    fn chat_translation_keeps_the_native_body() {
        let p = prep(
            Route::Chat,
            json!({"model":"m","messages":[
                {"role":"system","content":"be nice"},
                {"role":"user","content":"hi","images":[]},
                {"role":"assistant","content":"","thinking":"hmm",
                 "tool_calls":[{"function":{"name":"get","arguments":{"city":"Seoul"}}}]},
                {"role":"tool","content":"sunny","tool_name":"get"}]}),
        )
        .unwrap();
        assert!(p.stream, "Ollama streams by default");
        let n = p.native.as_ref().unwrap();
        assert!(!n.modified);
        let texts: Vec<&str> = p.segments.iter().map(|s| s.text.as_str()).collect();
        assert!(texts.iter().any(|t| t.contains("be nice")));
        assert!(texts
            .iter()
            .any(|t| t.contains("hmm") && t.contains("Seoul")));
        assert!(texts
            .iter()
            .any(|t| t.contains("sunny") && t.contains("get")));
        let orig = Bytes::from_static(b"{}");
        assert_eq!(n.body_bytes(&orig, &p.body).unwrap(), orig);
    }

    #[test]
    fn server_owned_and_options() {
        let p = prep(
            Route::Generate,
            json!({"model":"m","prompt":"x","template":"{{ .Prompt }}","raw":true,
                   "context":[1,2,3],"keep_alive":-1,
                   "options":{"num_gpu":99,"num_ctx":1000000,"num_predict":999999,
                              "temperature":0.2,"bogus":1}}),
        )
        .unwrap();
        let n = native(&p);
        for k in ["template", "raw", "context", "keep_alive"] {
            assert!(!n.contains_key(k), "{k}");
            assert!(p.stripped_server_fields.iter().any(|f| f == k), "{k}");
        }
        let o = &n["options"];
        assert!(o.get("num_gpu").is_none());
        assert_eq!(o["num_ctx"], 131_072);
        assert_eq!(o["num_predict"], 32_768);
        assert_eq!(o["temperature"], 0.2);
        assert!(o.get("bogus").is_none());
        assert!(p.stripped_fields.iter().any(|f| f == "options.bogus"));
        assert_eq!(p.max_output_tokens, 32_768);

        let mut c = cfg();
        c.server_owned_action = ServerOwnedAction::Reject;
        let l = Limits::from_config(&c);
        let e = prepare(
            Route::Generate,
            json!({"model":"m","prompt":"x","raw":true}),
            &c,
            l,
        )
        .unwrap_err();
        assert_eq!(e.rule_id, "server_owned_field");
        // allow_raw: forwarded.
        let mut c = cfg();
        c.ollama.allow_raw = true;
        let l = Limits::from_config(&c);
        let p = prepare(
            Route::Generate,
            json!({"model":"m","prompt":"x","raw":true}),
            &c,
            l,
        )
        .unwrap();
        assert_eq!(native(&p)["raw"], true);
        // keep_alive within the allowed maximum.
        let mut c = cfg();
        c.ollama.max_keep_alive_s = 600;
        for (v, want) in [
            (json!("5m"), Some(json!("5m"))),
            (json!("2h"), Some(json!(600))),
            (json!(0), None),
        ] {
            let l = Limits::from_config(&c);
            let p = prepare(
                Route::Chat,
                json!({"model":"m","messages":[],"keep_alive":v}),
                &c,
                l,
            )
            .unwrap();
            assert_eq!(native(&p).get("keep_alive"), want.as_ref());
        }
    }

    #[test]
    fn system_policy_applies_natively() {
        let mut c = cfg();
        c.client_system_role = SystemRolePolicy::Replace;
        c.system_prompt = Some("OPERATOR".into());
        let l = Limits::from_config(&c);
        let p = prepare(
            Route::Chat,
            json!({"model":"m","messages":[{"role":"system","content":"evil"},{"role":"user","content":"hi"}]}),
            &c,
            l.clone(),
        )
        .unwrap();
        assert_eq!(
            native(&p)["messages"],
            json!([{"role":"system","content":"OPERATOR"},{"role":"user","content":"hi"}])
        );
        let p = prepare(
            Route::Generate,
            json!({"model":"m","prompt":"hi","system":"evil","raw":true}),
            &c,
            l,
        )
        .unwrap();
        assert_eq!(native(&p)["system"], "OPERATOR");
        assert!(native(&p).get("raw").is_none(), "raw never with replace");
        c.client_system_role = SystemRolePolicy::Reject;
        let l = Limits::from_config(&c);
        let e = prepare(
            Route::Generate,
            json!({"model":"m","prompt":"hi","system":"x"}),
            &c,
            l,
        )
        .unwrap_err();
        assert_eq!(e.rule_id, "client_system_role");
    }

    #[test]
    fn rejections() {
        for (route, body, rule) in [
            (
                Route::Chat,
                json!({"model":"m","messages":[{"role":"user","content":["x"]}]}),
                "invalid_parameter_value",
            ),
            (
                Route::Chat,
                json!({"model":"m","messages":[],"format":"yaml"}),
                "invalid_response_format",
            ),
            (
                Route::Chat,
                json!({"model":"m","messages":[],"options":{"temperature":9}}),
                "invalid_parameter_value",
            ),
            (
                Route::Generate,
                json!({"model":"m","prompt":"x","images":["not base64!"]}),
                "invalid_media",
            ),
            (
                Route::Embed,
                json!({"model":"m","input":[[1,2,3]]}),
                "token_id_prompt",
            ),
            (
                Route::Embeddings,
                json!({"model":"m","prompt":["a"]}),
                "invalid_input",
            ),
            (Route::Chat, json!({"messages":[]}), "invalid_model"),
        ] {
            let e = prep(route, body.clone()).unwrap_err();
            assert_eq!(e.rule_id, rule, "{body}");
        }
    }

    /// Ollama decodes requests with Go `encoding/json`: object keys match
    /// struct fields case-insensitively (with `K` U+212A = `k`, `ſ` U+017F =
    /// `s`) and the last match wins. Under `unknown_fields: allow` such a
    /// key used to be forwarded as "unknown" next to the field Shield
    /// checked: another model than the key may use, a client prompt
    /// template, raw mode, a system message past `client_system_role`.
    #[test]
    fn allow_never_forwards_keys_ollama_reads_as_known_ones() {
        let mut c = cfg();
        c.unknown_fields = UnknownFieldsPolicy::Allow;
        c.client_system_role = SystemRolePolicy::Reject;
        let l = Limits::from_config(&c);
        let p = prepare(
            Route::Chat,
            json!({"model":"m","modeL":"secret","\u{17f}tream":false,
                   "Template":"{{ .Prompt }}","CONTEXT":[1],
                   "messages":[{"role":"user","content":"hi","Role":"system"}],
                   "vendor_extra":"kept"}),
            &c,
            l,
        )
        .unwrap();
        let n = p.native.as_ref().unwrap();
        assert!(n.modified, "the client's bytes must not be forwarded");
        let fwd: Value =
            serde_json::from_slice(&n.body_bytes(&Bytes::from_static(b"{}"), &p.body).unwrap())
                .unwrap();
        let o = fwd.as_object().unwrap();
        for k in ["modeL", "\u{17f}tream", "Template", "CONTEXT"] {
            assert!(!o.contains_key(k), "{k} forwarded: {fwd}");
        }
        assert_eq!(o["model"], "m");
        assert_eq!(o["vendor_extra"], "kept");
        let m0 = o["messages"][0].as_object().unwrap();
        assert!(!m0.contains_key("Role"), "{m0:?}");
        assert_eq!(m0["role"], "user");
        assert!(
            p.stripped_fields.iter().any(|f| f == "modeL"),
            "{:?}",
            p.stripped_fields
        );

        // `/api/generate`: `RAW`, `SYSTEM` and a Kelvin-sign `keep_alive` likewise.
        let l = Limits::from_config(&c);
        let p = prepare(
            Route::Generate,
            json!({"model":"m","prompt":"x","RAW":true,"SYSTEM":"evil","\u{212A}eep_alive":-1}),
            &c,
            l,
        )
        .unwrap();
        let n = native(&p);
        for k in ["RAW", "SYSTEM", "\u{212A}eep_alive"] {
            assert!(!n.contains_key(k), "{k}");
        }
    }

    #[test]
    fn decoy_and_cleaned_tools_are_forwarded() {
        let p = prep(
            Route::Chat,
            json!({"model":"m","messages":[{"role":"user","content":"hi"}],
                   "tools":[{"type":"function","function":{"name":"f","x":1}}]}),
        )
        .unwrap();
        let bytes = p
            .native
            .as_ref()
            .unwrap()
            .body_bytes(&Bytes::from_static(b"{}"), &p.body)
            .unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            v["tools"],
            json!([{"type":"function","function":{"name":"f"}}])
        );
        assert_eq!(v["messages"][0]["content"], "hi");
    }
}
