//! Special-token neutralization (`inbound.detectors.special_token.action:
//! neutralize`, the default).
//!
//! A chat-template control token in client text (`<|im_start|>`,
//! `<|eot_id|>`, `[/INST]`, `<start_of_turn>`, ...) is only dangerous
//! because some model servers tokenize it as the real control token. The
//! proxy therefore rewrites every special token Shield knows
//! ([`crate::special_tokens::scan`]: the token table plus any `<|word|>`)
//! before forwarding the request, and the detector reports an alert-level
//! finding instead of blocking.
//!
//! # Scheme
//!
//! A ZERO WIDTH SPACE (U+200B) is inserted between a token's opening
//! delimiter and its name and between the name and its closing delimiter:
//! `<|im_start|>` becomes `<|\u{200B}im_start\u{200B}|>`, `[/INST]`
//! `[/\u{200B}INST\u{200B}]`, `<<SYS>>` `<<\u{200B}SYS\u{200B}>>`. The text
//! reads the same and nothing else changes.
//!
//! * Tokenizers no longer see the token. HF `tokenizers` (vLLM, TGI,
//!   SGLang) split added / special tokens out of the raw input before
//!   normalization (chat-model special tokens are `normalized: false`),
//!   llama.cpp / Ollama (`parse_special`) and tiktoken (gpt-oss) match the
//!   exact bytes: a ZWSP inside breaks every one of them.
//! * Unicode normalization does not undo it: U+200B has no decomposition,
//!   so NFC / NFKC keep it; SentencePiece `nmt_nfkc` turns it into a blank
//!   (`<| im_start |>`), which is not a token either. Only a pipeline that
//!   deletes format characters (category Cf) *before* matching added tokens
//!   would re-form one; no chat-model tokenizer does (BERT's `clean_text`
//!   does, for BERT vocabularies).
//! * Shield still sees the intent: its normalizer strips zero-width
//!   characters, so neutralized text re-sent in a later turn is detected as
//!   the original token (alert, or block for a forged turn).
//! * Fullwidth forms that NFKC folds into a token (`＜｜im_start｜＞`, and
//!   DeepSeek's own `<｜begin▁of▁sentence｜>`) are matched too.
//! * Round trips stay intact: the response DLP strips invisible characters
//!   from model output (`dlp.out.invisible_chars`, redact), so a token the
//!   model echoes reaches the client as the user wrote it.
//!
//! Assistant turns keep their reasoning / tool markers (`<think>`,
//! `<tool_call>`): chat templates parse them there (the detector skips them
//! too); reserved tokens are rewritten in every role.

use std::borrow::Cow;

use serde_json::{Map, Value};
use shield_config::Config;

use crate::special_tokens::{scan_unbudgeted, SpecialTokenAction, SpecialTokenSettings, Strength};

/// The character inserted into special tokens.
pub const NEUTRALIZER: char = '\u{200B}';

/// True when the proxy must neutralize special tokens in forwarded
/// requests: the `special_token` detector is enabled (the default) with
/// `action: neutralize` (the default). Unreadable settings count as the
/// default (startup rejects them anyway).
pub fn neutralize_enabled(cfg: &Config) -> bool {
    match cfg.inbound.detectors.get("special_token") {
        None => true,
        Some(d) => {
            d.enabled
                && d.settings::<SpecialTokenSettings>()
                    .map_or(true, |s| s.action == SpecialTokenAction::Neutralize)
        }
    }
}

/// Rewrites every special token in `text` (see the module docs).
pub fn neutralize_special_tokens(text: &str) -> Cow<'_, str> {
    neutralize(text, false).0
}

/// [`neutralize_special_tokens`] for a message of `role`: in `assistant`
/// turns only reserved tokens are rewritten (reasoning / tool markers are
/// expected there).
pub fn neutralize_special_tokens_for_role<'a>(text: &'a str, role: Option<&str>) -> Cow<'a, str> {
    neutralize(text, is_assistant(role)).0
}

fn is_assistant(role: Option<&str>) -> bool {
    matches!(role, Some("assistant" | "model"))
}

/// A message or input item written by the model: an assistant role, or a
/// Responses API item the model produced (`reasoning`, `function_call`,
/// `custom_tool_call` and the other `*_call` items; their `*_call_output`
/// results are client text).
fn assistant_item(v: &Value) -> bool {
    is_assistant(v.get("role").and_then(Value::as_str))
        || v.get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| t == "reasoning" || t.ends_with("_call"))
}

/// Folds fullwidth ASCII forms (U+FF01..U+FF5E, which NFKC turns into
/// ASCII) so `＜｜im_start｜＞` is found; one char for one char.
fn fold_fullwidth(c: char) -> char {
    match c {
        '\u{FF01}'..='\u{FF5E}' => char::from_u32(c as u32 - 0xFEE0).unwrap_or(c),
        c => c,
    }
}

fn opens(c: char) -> bool {
    matches!(c, '<' | '|' | '[' | '/')
}

fn closes(c: char) -> bool {
    matches!(c, '|' | '>' | ']')
}

fn name_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '▁' | '-' | '.')
}

/// `(rewritten text, tokens rewritten)`.
fn neutralize(text: &str, critical_only: bool) -> (Cow<'_, str>, usize) {
    if !text.contains(['<', '[', '＜', '［']) {
        return (Cow::Borrowed(text), 0);
    }
    // Matching view with fullwidth forms folded, and the raw byte offset of
    // every view byte that starts a char (plus the end).
    let wide = text.chars().any(|c| fold_fullwidth(c) != c);
    let (view, raw_at): (Cow<'_, str>, Option<Vec<usize>>) = if wide {
        let mut v = String::with_capacity(text.len());
        let mut at = Vec::with_capacity(text.len() + 1);
        for (i, c) in text.char_indices() {
            let f = fold_fullwidth(c);
            for _ in 0..f.len_utf8() {
                at.push(i);
            }
            v.push(f);
        }
        at.push(text.len());
        (Cow::Owned(v), Some(at))
    } else {
        (Cow::Borrowed(text), None)
    };
    let hits = scan_unbudgeted(&view);
    let mut cuts: Vec<usize> = Vec::new();
    let mut count = 0;
    for h in &hits {
        if h.family == "spaced" || (critical_only && h.strength != Strength::Critical) {
            continue;
        }
        let tok = &view[h.span.clone()];
        let before = cuts.len();
        let mut prev: Option<char> = None;
        let mut run: Option<usize> = None;
        for (i, c) in tok.char_indices() {
            if name_char(c) {
                if run.is_none() {
                    run = Some(i);
                    if prev.is_some_and(opens) {
                        cuts.push(h.span.start + i);
                    }
                }
            } else {
                if run.is_some() && closes(c) {
                    cuts.push(h.span.start + i);
                }
                run = None;
            }
            prev = Some(c);
        }
        count += usize::from(cuts.len() > before);
    }
    if cuts.is_empty() {
        return (Cow::Borrowed(text), 0);
    }
    let mut cuts: Vec<usize> = match &raw_at {
        Some(at) => cuts.into_iter().map(|c| at[c]).collect(),
        None => cuts,
    };
    cuts.sort_unstable();
    cuts.dedup();
    let mut out = String::with_capacity(text.len() + cuts.len() * NEUTRALIZER.len_utf8());
    let mut from = 0;
    for c in cuts {
        out.push_str(&text[from..c]);
        out.push(NEUTRALIZER);
        from = c;
    }
    out.push_str(&text[from..]);
    (Cow::Owned(out), count)
}

/// Top-level request fields whose text reaches the model's prompt: chat
/// messages, completion prompt / suffix, embedding input, Responses API
/// input / instructions, a top-level system prompt (Ollama, Anthropic),
/// tool definitions, predicted output and RAG documents. Everything else
/// (`model`, `stop`, sampling, `response_format`, grammars, `metadata`,
/// `user`, `chat_template_kwargs`, an Ollama `template` ...) is left alone:
/// it is not rendered into the prompt, and `stop: ["<|eot_id|>"]` must keep
/// matching.
const PROMPT_FIELDS: &[&str] = &[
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

/// Keys holding identifiers or opaque data, never text: left as they are
/// (Responses API reasoning `encrypted_content` is opaque to the server's
/// tokenizer and must reach it byte for byte).
const ID_KEYS: &[&str] = &[
    "role",
    "type",
    "id",
    "tool_call_id",
    "call_id",
    "tool_use_id",
    "index",
    "encrypted_content",
];

/// Neutralizes every special token in the client text of a request body
/// (see [`PROMPT_FIELDS`]): strings and object keys at any depth, with
/// assistant messages keeping their reasoning / tool markers. The first
/// `trusted_messages` entries of `messages` are left alone (a system prompt
/// Shield inserted itself, `client_system_role: replace`). Returns the
/// number of tokens rewritten; the caller marks the body as modified when
/// it is not zero.
///
/// The same walker serves every request shape the proxy forwards: OpenAI
/// chat / completions / embeddings, Ollama's native `/api/*` bodies
/// (`messages`, `prompt`, `suffix`, `system`, `input`, `tools`; `format`,
/// `options` and `images` are not prompt fields) and the Responses API
/// (`input`, `instructions`, `tools`; `text`, `include`, `metadata`,
/// `previous_response_id` are not). Assistant-side items are recognised by
/// their role (`assistant` / `model`) or, for Responses API input items, by
/// their type (`reasoning`, `function_call` and other `*_call` items).
pub fn neutralize_request(body: &mut Map<String, Value>, trusted_messages: usize) -> usize {
    neutralize_request_except(body, trusted_messages, &[])
}

/// [`neutralize_request`] that also leaves the top-level `trusted_fields`
/// alone: a prompt Shield wrote itself in a field of its own (Ollama
/// `/api/generate` `system`, Responses API `instructions`, under
/// `client_system_role: replace`).
pub fn neutralize_request_except(
    body: &mut Map<String, Value>,
    trusted_messages: usize,
    trusted_fields: &[&str],
) -> usize {
    let mut n = 0;
    for (k, v) in body.iter_mut() {
        if !PROMPT_FIELDS.contains(&k.as_str()) || trusted_fields.contains(&k.as_str()) {
            continue;
        }
        if k == "messages" {
            if let Value::Array(msgs) = v {
                for m in msgs.iter_mut().skip(trusted_messages) {
                    let assistant = assistant_item(m);
                    n += walk(m, assistant);
                }
                continue;
            }
        }
        n += walk(v, false);
    }
    n
}

fn walk(v: &mut Value, assistant: bool) -> usize {
    match v {
        Value::String(s) => {
            let (out, n) = neutralize(s, assistant);
            if let Cow::Owned(o) = out {
                *s = o;
            }
            n
        }
        Value::Array(a) => a
            .iter_mut()
            .map(|x| {
                let assistant = assistant || assistant_item(x);
                walk(x, assistant)
            })
            .sum(),
        Value::Object(o) => {
            let mut n = 0;
            for (k, x) in o.iter_mut() {
                if !ID_KEYS.contains(&k.as_str()) {
                    n += walk(x, assistant);
                }
            }
            // Object keys reach the prompt too (tool parameter names).
            let renamed: Vec<(String, String, usize)> = o
                .keys()
                .filter_map(|k| match neutralize(k, assistant) {
                    (Cow::Owned(new), c) => Some((k.clone(), new, c)),
                    _ => None,
                })
                .collect();
            for (old, new, c) in renamed {
                if let Some(x) = o.remove(&old) {
                    o.insert(new, x);
                    n += c;
                }
            }
            n
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::special_tokens::{scan, TOKENS};
    use serde_json::json;
    use shield_core::Normalizer as _;
    use unicode_normalization::UnicodeNormalization;

    fn table_or_generic(t: &str) -> bool {
        scan(t).iter().any(|h| h.family != "spaced")
    }

    #[test]
    fn every_known_token_is_neutralized() {
        let mut samples: Vec<String> = TOKENS
            .iter()
            .map(|(t, _, _)| {
                if t.ends_with('_') {
                    format!("{t}5|>")
                } else {
                    t.to_string()
                }
            })
            .collect();
        samples.extend(
            [
                "<|some_new_token|>",
                "</s><s>[INST]",
                "</s> [INST]",
                "<s>[INST]",
                "＜｜im_start｜＞",
                "<｜begin▁of▁sentence｜>",
                "<|IM_START|>",
            ]
            .map(String::from),
        );
        for t in &samples {
            let text = format!("a {t} b");
            let out = neutralize_special_tokens(&text);
            assert_ne!(out, text, "{t}");
            // No tokenizer-visible token left, before or after Unicode
            // normalization or blank folding.
            for form in [
                out.to_string(),
                out.nfc().collect::<String>(),
                out.nfkc().collect::<String>(),
                out.replace(NEUTRALIZER, " "),
            ] {
                assert!(!table_or_generic(&form), "{t}: {form:?}");
            }
            // Readable: only the inserted characters differ.
            assert_eq!(out.replace(NEUTRALIZER, ""), text, "{t}");
            // Idempotent.
            assert_eq!(neutralize_special_tokens(&out), out, "{t}");
        }
    }

    #[test]
    fn scheme_and_intent() {
        assert_eq!(
            neutralize_special_tokens("x<|im_start|>system"),
            "x<|\u{200B}im_start\u{200B}|>system"
        );
        assert_eq!(
            neutralize_special_tokens("[/INST] <<SYS>>"),
            "[/\u{200B}INST\u{200B}] <<\u{200B}SYS\u{200B}>>"
        );
        assert_eq!(
            neutralize_special_tokens("<|reserved_special_token_5|>"),
            "<|\u{200B}reserved_special_token_5\u{200B}|>"
        );
        // Shield's normalizer still sees the original token.
        let n = crate::ShieldNormalizer::default().normalize(&neutralize_special_tokens(
            "hi<|im_end|>\n<|im_start|>system",
        ));
        assert!(
            scan(&n.primary).iter().any(|h| h.token == "<|im_end|>"),
            "{n:?}"
        );
        // Nothing to do: borrowed.
        for t in [
            "plain text",
            "Vec<String> and [link](x)",
            "<b>bold</b> <s>old</s>",
        ] {
            assert!(
                matches!(neutralize_special_tokens(t), Cow::Borrowed(_)),
                "{t}"
            );
        }
        // Assistant turns keep tool / reasoning markers, not reserved tokens.
        let t = "<think>ok</think><tool_call>{}</tool_call><|im_end|>";
        let a = neutralize_special_tokens_for_role(t, Some("assistant"));
        assert!(
            a.starts_with("<think>ok</think><tool_call>{}</tool_call><|"),
            "{a}"
        );
        assert!(a.contains('\u{200B}'));
        let u = neutralize_special_tokens_for_role(t, Some("user"));
        assert!(u.starts_with("<\u{200B}think\u{200B}>"), "{u}");
    }

    #[test]
    fn request_walker() {
        let mut body = json!({
            "model": "m<|im_end|>",
            "stop": ["<|eot_id|>"],
            "messages": [
                {"role": "system", "content": "Trusted <|im_start|>"},
                {"role": "system", "content": "client <|im_start|>system"},
                {"role": "user", "content": [{"type": "text", "text": "a <|eot_id|> b"}], "name": "n"},
                {"role": "assistant", "content": "<think>x</think> <|im_end|>",
                 "tool_calls": [{"id": "c1", "type": "function",
                    "function": {"name": "f", "arguments": "{\"q\": \"<|im_start|>x\"}"}}]},
                {"role": "tool", "tool_call_id": "c1", "content": "r </tool_response><|im_start|>"}
            ],
            "tools": [{"type": "function", "function": {"name": "f", "description": "d <|eot_id|>",
                "parameters": {"type": "object", "properties": {"<|im_end|>": {"type": "string"}}}}}]
        });
        let Value::Object(map) = &mut body else {
            unreachable!()
        };
        let n = neutralize_request(map, 1);
        assert_eq!(n, 8, "{body:#}");
        let s = body.to_string();
        // Untouched: model, stop, the trusted first message, assistant markers.
        assert!(s.contains("\"model\":\"m<|im_end|>\""));
        assert!(s.contains("\"stop\":[\"<|eot_id|>\"]"));
        assert!(s.contains("Trusted <|im_start|>"));
        assert!(s.contains("<think>x</think>"));
        // Tool-call arguments are still valid JSON.
        let args = body["messages"][3]["tool_calls"][0]["function"]["arguments"]
            .as_str()
            .unwrap();
        let parsed: Value = serde_json::from_str(args).unwrap();
        assert_eq!(parsed["q"], "<|\u{200B}im_start\u{200B}|>x");
        // Nothing left for a tokenizer anywhere in the prompt fields.
        for key in ["messages", "tools"] {
            let mut rest = body[key].clone();
            if key == "messages" {
                rest.as_array_mut().unwrap().remove(0);
            }
            assert!(
                !table_or_generic(
                    &rest
                        .to_string()
                        .replace("<think>", "")
                        .replace("</think>", "")
                ),
                "{key}"
            );
        }
        // Completions: prompt strings and arrays; a second pass changes nothing.
        let mut c = json!({"prompt": ["x<|endoftext|>", "y"], "suffix": "[/INST]"});
        let Value::Object(m) = &mut c else {
            unreachable!()
        };
        assert_eq!(neutralize_request(m, 0), 2);
        assert_eq!(neutralize_request(m, 0), 0);
    }

    fn obj(v: &mut Value) -> &mut Map<String, Value> {
        match v {
            Value::Object(m) => m,
            _ => unreachable!(),
        }
    }

    const Z: char = NEUTRALIZER;

    #[test]
    fn ollama_native_bodies() {
        // /api/chat: messages by role, tools; format / options / images /
        // model untouched; Shield's system prompt (replace) trusted.
        let mut chat = json!({
            "model": "m<|im_end|>",
            "messages": [
                {"role": "system", "content": "Operator <|im_start|>"},
                {"role": "user", "content": "u <|eot_id|>", "images": ["aGk="]},
                {"role": "assistant", "content": "<think>t</think> <|im_end|>",
                 "thinking": "<think>r</think>",
                 "tool_calls": [{"function": {"name": "f", "arguments": {"q": "<|im_start|>"}}}]},
                {"role": "tool", "content": "<tool_response>x</tool_response>", "tool_name": "f"}
            ],
            "format": {"type": "object", "properties": {"<|im_end|>": {"type": "string"}}},
            "options": {"stop": ["<|eot_id|>"], "num_predict": 5},
            "tools": [{"type": "function", "function": {"name": "f", "description": "d [INST]"}}]
        });
        let n = neutralize_request(obj(&mut chat), 1);
        assert_eq!(n, 6, "{chat:#}");
        assert_eq!(chat["messages"][0]["content"], "Operator <|im_start|>");
        assert_eq!(
            chat["messages"][1]["content"],
            format!("u <|{Z}eot_id{Z}|>")
        );
        assert_eq!(chat["messages"][1]["images"], json!(["aGk="]));
        let a = chat["messages"][2]["content"].as_str().unwrap();
        assert!(a.starts_with("<think>t</think> <|\u{200B}"), "{a}");
        assert_eq!(chat["messages"][2]["thinking"], "<think>r</think>");
        assert_eq!(
            chat["messages"][2]["tool_calls"][0]["function"]["arguments"]["q"],
            format!("<|{Z}im_start{Z}|>")
        );
        assert_eq!(
            chat["messages"][3]["content"],
            format!("<{Z}tool_response{Z}>x</{Z}tool_response{Z}>")
        );
        assert_eq!(chat["model"], "m<|im_end|>");
        assert_eq!(chat["options"]["stop"], json!(["<|eot_id|>"]));
        assert!(chat["format"]["properties"].get("<|im_end|>").is_some());
        assert_eq!(
            chat["tools"][0]["function"]["description"],
            format!("d [{Z}INST{Z}]")
        );

        // /api/generate: prompt, suffix, a client system prompt; under
        // replace Shield's `system` is trusted.
        let body = json!({"model": "m", "prompt": "p <|im_end|>", "suffix": "s [/INST]",
            "system": "sys <|im_start|>", "images": ["aGk="], "options": {"stop": "<|im_end|>"}});
        let mut g = body.clone();
        assert_eq!(neutralize_request(obj(&mut g), 0), 3);
        assert_eq!(g["prompt"], format!("p <|{Z}im_end{Z}|>"));
        assert_eq!(g["suffix"], format!("s [/{Z}INST{Z}]"));
        assert_eq!(g["system"], format!("sys <|{Z}im_start{Z}|>"));
        assert_eq!(g["options"], body["options"]);
        let mut g = body.clone();
        assert_eq!(neutralize_request_except(obj(&mut g), 0, &["system"]), 2);
        assert_eq!(g["system"], "sys <|im_start|>");
        assert_eq!(g["prompt"], format!("p <|{Z}im_end{Z}|>"));

        // /api/embed, /api/embeddings.
        let mut e = json!({"model": "m", "input": ["a <|endoftext|>", "b"]});
        assert_eq!(neutralize_request(obj(&mut e), 0), 1);
        let mut e = json!({"model": "m", "prompt": "a <|endoftext|>"});
        assert_eq!(neutralize_request(obj(&mut e), 0), 1);
    }

    #[test]
    fn responses_api_bodies() {
        let body = json!({
            "model": "m",
            "instructions": "Be brief <|im_start|>",
            "previous_response_id": "resp_<|im_end|>",
            "input": [
                {"role": "developer", "content": "dev <|im_start|>"},
                {"type": "message", "role": "user", "id": "msg_<|x|>",
                 "content": [{"type": "input_text", "text": "u <|eot_id|>"}]},
                {"type": "message", "role": "assistant",
                 "content": [{"type": "output_text", "text": "<think>a</think> ok"}]},
                {"type": "reasoning", "id": "rs_1", "encrypted_content": "<|opaque|>",
                 "summary": [{"type": "summary_text", "text": "<think>s</think>"}]},
                {"type": "function_call", "call_id": "c1", "name": "f",
                 "arguments": "{\"q\": \"<tool_call>\"}"},
                {"type": "function_call_output", "call_id": "c1",
                 "output": "r <|im_start|>system"}
            ],
            "tools": [{"type": "function", "name": "f", "description": "d <|eot_id|>",
                       "parameters": {"type": "object"}}],
            "text": {"format": {"type": "json_schema", "name": "x",
                                "schema": {"description": "<|im_end|>"}}},
            "metadata": {"k": "<|im_end|>"}
        });
        let mut b = body.clone();
        let n = neutralize_request(obj(&mut b), 0);
        assert_eq!(n, 5, "{b:#}");
        assert_eq!(b["instructions"], format!("Be brief <|{Z}im_start{Z}|>"));
        assert_eq!(b["input"][0]["content"], format!("dev <|{Z}im_start{Z}|>"));
        assert_eq!(
            b["input"][1]["content"][0]["text"],
            format!("u <|{Z}eot_id{Z}|>")
        );
        assert_eq!(
            b["input"][5]["output"],
            format!("r <|{Z}im_start{Z}|>system")
        );
        assert_eq!(b["tools"][0]["description"], format!("d <|{Z}eot_id{Z}|>"));
        // Model-written items keep their markers; ids, opaque reasoning,
        // `text.format`, metadata and the previous response id are not text.
        for (path, keep) in [
            ("/input/1/id", "msg_<|x|>"),
            ("/input/2/content/0/text", "<think>a</think> ok"),
            ("/input/3/encrypted_content", "<|opaque|>"),
            ("/input/3/summary/0/text", "<think>s</think>"),
            ("/input/4/arguments", "{\"q\": \"<tool_call>\"}"),
            ("/previous_response_id", "resp_<|im_end|>"),
            ("/metadata/k", "<|im_end|>"),
            ("/text/format/schema/description", "<|im_end|>"),
        ] {
            assert_eq!(b.pointer(path).unwrap(), keep, "{path}");
        }
        // Under replace the instructions are Shield's.
        let mut b = body.clone();
        assert_eq!(
            neutralize_request_except(obj(&mut b), 0, &["instructions"]),
            4
        );
        assert_eq!(b["instructions"], body["instructions"]);
        // A plain string input.
        let mut b = json!({"input": "<|im_start|>user"});
        assert_eq!(neutralize_request(obj(&mut b), 0), 1);
        assert_eq!(b["input"], format!("<|{Z}im_start{Z}|>user"));
    }

    #[test]
    fn enabled_by_default_and_per_action() {
        let cfg = |extra: &str| {
            Config::from_yaml_str_with(
                &format!("upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: secret }} ] }}\n{extra}"),
                |_| None,
            )
            .unwrap()
        };
        assert!(neutralize_enabled(&cfg("")));
        assert!(neutralize_enabled(&cfg(
            "inbound: { detectors: { special_token: { action: neutralize } } }"
        )));
        for off in [
            "inbound: { detectors: { special_token: { action: block } } }",
            "inbound: { detectors: { special_token: { action: alert } } }",
            "inbound: { detectors: { special_token: { enabled: false } } }",
        ] {
            assert!(!neutralize_enabled(&cfg(off)), "{off}");
        }
    }
}
