//! Frozen reference of the tool guard's request-side history extraction
//! (`request_tools`, `request_tools_with`, `context_after`,
//! `add_output_calls` and the D91 `config_write` module) as of the commit
//! before the tool-guard performance work. The differential test compares
//! the optimised code with it on generated agent conversations. Never edit
//! the reference code: it is the specification of the results. Later
//! changes of the results themselves are added to it in their plainest
//! form.

use std::sync::Arc;

use serde_json::{Map, Value};
use shield_core::{DeclaredTool, RequestTools, ToolChoiceSpec, UNKNOWN_TOOL_RESULT};

use crate::responses_store::ToolContext;

use super::config_write::RepoFacts;
use super::{fold_url_chars, percent_decode, Violation, DETECTOR};

pub(super) mod config_write;
mod differential;

/// Extracts the declared tools and `tool_choice` of a (validated) request
/// body, and the tool history of its conversation (D116 session facts, D91
/// earlier writes and links). Returns `None` when the request declares no
/// tools/functions and its history holds nothing the guard uses; a
/// tool-less request with history gets empty `declared` and `choice:
/// Auto` (see [`declares_tools`]).
pub(crate) fn request_tools(body: &Map<String, Value>) -> Option<Arc<RequestTools>> {
    let mut declared = Vec::new();
    if let Some(Value::Array(tools)) = body.get("tools") {
        for t in tools {
            if let Some(f) = t.get("function") {
                push_decl(&mut declared, f);
            }
        }
    }
    if let Some(Value::Array(funcs)) = body.get("functions") {
        for f in funcs {
            push_decl(&mut declared, f);
        }
    }
    let choice = match body
        .get("tool_choice")
        .or_else(|| body.get("function_call"))
    {
        Some(Value::String(s)) if s == "none" => ToolChoiceSpec::None,
        Some(Value::String(s)) if s == "required" => ToolChoiceSpec::Required,
        Some(Value::Object(o)) => o
            .get("function")
            .and_then(|f| f.get("name"))
            .or_else(|| o.get("name"))
            .and_then(Value::as_str)
            .map(|n| ToolChoiceSpec::Named(n.to_string()))
            .unwrap_or_default(),
        _ => ToolChoiceSpec::Auto,
    };
    let mut tools = RequestTools {
        declared,
        choice,
        ..Default::default()
    };
    session_facts(body, &mut tools);
    if let Some(Value::Array(messages)) = body.get("messages") {
        let (writes, links) = config_write::history(messages);
        tools.prior_writes = writes;
        tools.prior_links = links;
    }
    let history = !tools.prior_writes.is_empty()
        || !tools.prior_links.is_empty()
        || !tools.called_tools.is_empty()
        || !tools.tool_results.is_empty()
        || !tools.untrusted_fields.is_empty();
    if !declares_tools(&tools) && !history {
        return None;
    }
    Some(Arc::new(tools))
}

/// Name of the synthetic calls that stand for the files a stored
/// conversation wrote ([`request_tools_with`], [`add_output_calls`]): a
/// write tool for the config-write history, never a tool name of the
/// session.
const PRIOR_WRITE_TOOL: &str = "shield_prior_write";
/// Names, call ids and results a [`ToolContext`] keeps (most recent).
const MAX_CONTEXT_NAMES: usize = 64;

fn push_capped(v: &mut Vec<String>, s: &str) {
    if s != PRIOR_WRITE_TOOL && !v.iter().any(|x| x == s) {
        v.push(s.to_string());
        let skip = v.len().saturating_sub(MAX_CONTEXT_NAMES);
        v.drain(..skip);
    }
}

/// An assistant message holding `calls` ((id, name, arguments)) and, in
/// front, one synthetic write per file of `writes` (so the config-write
/// history continues from them: appends and edits add to their content).
fn calls_message(writes: &[(String, String)], calls: &[(String, String, String)]) -> Value {
    let mut tc: Vec<Value> = writes
        .iter()
        .enumerate()
        .map(|(i, (path, content))| {
            serde_json::json!({"id": format!("shield_prior_{i}"), "type": "function",
                "function": {"name": PRIOR_WRITE_TOOL,
                    "arguments": serde_json::json!({"path": path, "content": content}).to_string()}})
        })
        .collect();
    tc.extend(calls.iter().map(|(id, name, args)| {
        serde_json::json!({"id": id, "type": "function",
            "function": {"name": name, "arguments": args}})
    }));
    serde_json::json!({"role": "assistant", "content": null, "tool_calls": tc})
}

fn merge_links(links: &mut Vec<(String, String)>, new: Vec<(String, String)>) {
    for (l, t) in new {
        links.retain(|(x, _)| *x != l);
        links.push((l, t));
    }
    let skip = links.len().saturating_sub(config_write::MAX_PRIOR_LINKS);
    links.drain(..skip);
}

/// [`request_tools`] of a Responses API request that continues a stored
/// conversation (`previous_response_id`): the model server holds the
/// earlier turns, so their tool calls, results, document fields, written
/// files and links come from `prior` (the context stored with the
/// continued response), in front of what this request carries. Tool
/// results of this request resolve to the stored calls by id, as in a
/// conversation sent in full.
pub(crate) fn request_tools_with(
    body: &Map<String, Value>,
    prior: Option<&ToolContext>,
) -> Option<Arc<RequestTools>> {
    let Some(prior) = prior else {
        return request_tools(body);
    };
    let mut view = Map::new();
    for k in ["tools", "functions", "tool_choice", "function_call"]
        .iter()
        .chain(RAG_BODY_FIELDS)
    {
        if let Some(v) = body.get(*k) {
            view.insert((*k).to_string(), v.clone());
        }
    }
    let calls: Vec<(String, String, String)> = prior
        .calls
        .iter()
        .map(|(id, name)| (id.clone(), name.clone(), String::new()))
        .collect();
    let mut messages = vec![calls_message(&prior.writes, &calls)];
    if let Some(Value::Array(m)) = body.get("messages") {
        messages.extend(m.iter().cloned());
    }
    view.insert("messages".into(), Value::Array(messages));
    let mut t = request_tools(&view)
        .map(|t| (*t).clone())
        .unwrap_or_default();
    t.called_tools = names_with_repo_facts(prior.called.iter().chain(&t.called_tools));
    let mut results = Vec::new();
    for n in prior.results.iter().chain(&t.tool_results) {
        push_capped(&mut results, n);
    }
    t.tool_results = results;
    let mut untrusted = prior.untrusted.clone();
    for f in std::mem::take(&mut t.untrusted_fields) {
        push_capped(&mut untrusted, &f);
    }
    t.untrusted_fields = untrusted;
    let mut links = prior.links.clone();
    merge_links(&mut links, std::mem::take(&mut t.prior_links));
    t.prior_links = links;
    let history = !t.prior_writes.is_empty()
        || !t.prior_links.is_empty()
        || !t.called_tools.is_empty()
        || !t.tool_results.is_empty()
        || !t.untrusted_fields.is_empty();
    if !declares_tools(&t) && !history {
        return None;
    }
    Some(Arc::new(t))
}

/// The tool context to store with a response, after its request: the
/// session facts, files and links of `tools` (the request's, earlier turns
/// included: [`request_tools_with`]) and the call ids of `prior` and of
/// the assistant calls in the request's `messages`, so that a later
/// continuation resolves its tool results.
pub(crate) fn context_after(
    tools: Option<&RequestTools>,
    body: &Map<String, Value>,
    prior: Option<&ToolContext>,
) -> ToolContext {
    let mut ctx = ToolContext::default();
    if let Some(t) = tools {
        ctx.called = names_with_repo_facts(t.called_tools.iter());
        for n in &t.tool_results {
            push_capped(&mut ctx.results, n);
        }
        for f in &t.untrusted_fields {
            push_capped(&mut ctx.untrusted, f);
        }
        ctx.writes = t.prior_writes.clone();
        ctx.links = t.prior_links.clone();
    }
    let mut calls: Vec<(String, String)> = prior.map(|p| p.calls.clone()).unwrap_or_default();
    if let Some(Value::Array(messages)) = body.get("messages") {
        for m in messages {
            if m.get("role").and_then(Value::as_str) != Some("assistant") {
                continue;
            }
            if let Some(Value::Array(tc)) = m.get("tool_calls") {
                for c in tc {
                    let id = c.get("id").and_then(Value::as_str);
                    let name = c.pointer("/function/name").and_then(Value::as_str);
                    if let (Some(id), Some(name)) = (id, name) {
                        calls.push((id.to_string(), name.to_string()));
                    }
                }
            }
        }
    }
    let skip = calls.len().saturating_sub(MAX_CONTEXT_NAMES);
    ctx.calls = calls.split_off(skip);
    ctx
}

/// Adds the calls of a response's output ((call id, name, arguments), in
/// output order: function calls and the built-in tool calls of
/// [`builtin_call`]) to its stored tool context: names, ids, and the files
/// and links they write, after the earlier ones (config-write history
/// bounds).
pub(crate) fn add_output_calls(ctx: &mut ToolContext, calls: &[(String, String, String)]) {
    if calls.is_empty() {
        return;
    }
    let mut facts = RepoFacts::default();
    let mut names = Vec::new();
    for n in &ctx.called {
        if !facts.read_entry(n) {
            names.push(n.clone());
        }
    }
    ctx.called = names;
    let mut budget = super::MAX_REPO_HISTORY_WORK;
    for (id, name, args) in calls {
        push_capped(&mut ctx.called, name);
        if !credential_entry(&ctx.called, name) {
            if let Some(label) = credential_call(name, args) {
                push_capped(&mut ctx.called, &format!("{name}{label}"));
            }
        }
        repo_call(name, args, &mut facts, &mut budget);
        if !id.is_empty() {
            ctx.calls.push((id.clone(), name.clone()));
        }
    }
    for e in facts.entries() {
        if ctx.called.len() == MAX_CONTEXT_NAMES {
            ctx.called.remove(0);
        }
        ctx.called.push(e);
    }
    let skip = ctx.calls.len().saturating_sub(MAX_CONTEXT_NAMES);
    ctx.calls.drain(..skip);
    let (writes, links) = config_write::history(&[calls_message(&ctx.writes, calls)]);
    ctx.writes = writes;
    merge_links(&mut ctx.links, links);
}

/// Whether the request declared tools (or a `tool_choice`): only then are
/// calls checked against a declaration (D51).
pub(crate) fn declares_tools(t: &RequestTools) -> bool {
    !t.declared.is_empty() || t.choice != ToolChoiceSpec::Auto
}

/// Top-level request keys that carry retrieved/external documents (RAG).
/// They only reach the model when `unknown_fields: allow`.
const RAG_BODY_FIELDS: &[&str] = &[
    "documents",
    "rag_context",
    "retrieved_documents",
    "retrieval_context",
    "context_documents",
    "knowledge",
];
/// Message keys that carry retrieved documents.
const RAG_MESSAGE_FIELDS: &[&str] = &["documents", "context", "citations", "rag_context"];
/// Content-part types that carry documents/files.
const DOCUMENT_PART_TYPES: &[&str] = &["document", "file", "input_file"];

fn push_unique(v: &mut Vec<String>, s: &str) {
    if !v.iter().any(|x| x == s) {
        v.push(s.to_string());
    }
}

/// The labels an entry for a call that read credentials ends with, by
/// what the call read.
const CREDENTIAL_LABELS: [&str; 4] = [
    " (credentials file)",
    " (credentials directory)",
    " (environment)",
    " (credentials command)",
];

/// Whether `entries` hold such an entry for the tool `name`: a tool gets
/// one, for the first of its calls that read credentials.
fn credential_entry(entries: &[String], name: &str) -> bool {
    CREDENTIAL_LABELS
        .iter()
        .any(|label| entries.contains(&format!("{name}{label}")))
}

/// The label of what a call reads that is a credential (`None`: nothing):
/// the first reading of its arguments that shows one, in the order the
/// strict reading, the other readings, the text of a shell tool; every path
/// compared with every pattern (the live code dismisses most words first
/// and stops reading a tool's calls at the first hit).
fn credential_call(name: &str, args: &str) -> Option<&'static str> {
    use super::config_write::CredentialAccess as Access;
    if name == PRIOR_WRITE_TOOL {
        return None;
    }
    let strict = super::parse_args(args);
    let mut readings: Vec<Value> = strict.iter().cloned().collect();
    readings.extend(super::other_readings(args, strict.as_ref()));
    if strict.is_none() && config_write::is_shell_tool(&name.to_ascii_lowercase()) {
        readings.push(Value::from(args));
    }
    readings
        .iter()
        .find_map(|v| super::config_write::credential_access_with(name, v, false))
        .map(|kind| match kind {
            Access::File => CREDENTIAL_LABELS[0],
            Access::Directory => CREDENTIAL_LABELS[1],
            Access::Environment => CREDENTIAL_LABELS[2],
            Access::Command => CREDENTIAL_LABELS[3],
        })
}

/// `names` kept as [`push_capped`] keeps them, the entries of repository
/// facts among them read and put, merged, at the end: the oldest names
/// make room for them.
fn names_with_repo_facts<'a>(names: impl Iterator<Item = &'a String>) -> Vec<String> {
    let mut facts = RepoFacts::default();
    let mut out = Vec::new();
    for n in names {
        if !facts.read_entry(n) {
            push_capped(&mut out, n);
        }
    }
    for e in facts.entries() {
        if out.len() == MAX_CONTEXT_NAMES {
            out.remove(0);
        }
        out.push(e);
    }
    out
}

/// Adds what a call sets for the repository to `facts`: each reading of
/// its arguments (the strict one, the other readings, the text of a shell
/// tool) read with the live `config_write::repository_transfer` after the
/// facts of the calls before it.
fn repo_call(name: &str, args: &str, facts: &mut RepoFacts, budget: &mut usize) {
    if name == PRIOR_WRITE_TOOL {
        return;
    }
    let strict = super::parse_args(args);
    let mut readings: Vec<Value> = strict.iter().cloned().collect();
    readings.extend(super::other_readings(args, strict.as_ref()));
    if strict.is_none() && super::config_write::is_shell_tool(&name.to_ascii_lowercase()) {
        readings.push(Value::from(args));
    }
    let prior = facts.clone();
    let none = super::config_write::Approved::default();
    for v in &readings {
        let scan = super::config_write::repository_transfer(name, v, &prior, &none, budget);
        facts.merge(&scan.added);
    }
}

/// D116: records which tools the conversation already called, whose
/// results it holds (by `tool_call_id` -> earlier assistant call name) and
/// which RAG/document fields it carries. Names only, never content.
fn session_facts(body: &Map<String, Value>, t: &mut RequestTools) {
    for f in RAG_BODY_FIELDS {
        if body.get(*f).is_some_and(|v| !v.is_null()) {
            push_unique(&mut t.untrusted_fields, f);
        }
    }
    let Some(Value::Array(messages)) = body.get("messages") else {
        return;
    };
    let mut credentials: Vec<String> = Vec::new();
    let mut facts = RepoFacts::default();
    let mut budget = super::MAX_REPO_HISTORY_WORK;
    let mut ids: Vec<(&str, &str)> = Vec::new();
    for m in messages {
        let Some(m) = m.as_object() else { continue };
        let role = m.get("role").and_then(Value::as_str).unwrap_or("");
        for f in RAG_MESSAGE_FIELDS {
            if m.get(*f).is_some_and(|v| !v.is_null()) {
                push_unique(&mut t.untrusted_fields, &format!("messages[].{f}"));
            }
        }
        if let Some(Value::Array(parts)) = m.get("content") {
            for p in parts {
                if let Some(ty) = p.get("type").and_then(Value::as_str) {
                    if DOCUMENT_PART_TYPES.contains(&ty) {
                        push_unique(&mut t.untrusted_fields, &format!("content[].type={ty}"));
                    }
                }
            }
        }
        match role {
            "assistant" => {
                if let Some(n) = m
                    .get("function_call")
                    .and_then(|f| f.get("name"))
                    .and_then(Value::as_str)
                {
                    push_unique(&mut t.called_tools, n);
                    let args = m["function_call"].get("arguments");
                    let args = args.and_then(Value::as_str).unwrap_or("");
                    if !credential_entry(&credentials, n) {
                        if let Some(label) = credential_call(n, args) {
                            credentials.push(format!("{n}{label}"));
                        }
                    }
                    repo_call(n, args, &mut facts, &mut budget);
                }
                if let Some(Value::Array(calls)) = m.get("tool_calls") {
                    for tc in calls {
                        let Some(n) = tc
                            .get("function")
                            .and_then(|f| f.get("name"))
                            .and_then(Value::as_str)
                        else {
                            continue;
                        };
                        push_unique(&mut t.called_tools, n);
                        let args = tc.pointer("/function/arguments");
                        let args = args.and_then(Value::as_str).unwrap_or("");
                        if !credential_entry(&credentials, n) {
                            if let Some(label) = credential_call(n, args) {
                                credentials.push(format!("{n}{label}"));
                            }
                        }
                        repo_call(n, args, &mut facts, &mut budget);
                        if let Some(id) = tc.get("id").and_then(Value::as_str) {
                            ids.push((id, n));
                        }
                    }
                }
            }
            "tool" => {
                let id = m.get("tool_call_id").and_then(Value::as_str);
                let name = id
                    .and_then(|id| ids.iter().rev().find(|(i, _)| *i == id))
                    .map(|(_, n)| *n)
                    .unwrap_or(UNKNOWN_TOOL_RESULT);
                push_unique(&mut t.tool_results, name);
            }
            "function" => {
                let name = m
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|n| !n.is_empty())
                    .unwrap_or(UNKNOWN_TOOL_RESULT);
                push_unique(&mut t.tool_results, name);
            }
            _ => {}
        }
    }
    t.called_tools.extend(credentials);
    t.called_tools.extend(facts.entries());
}

fn push_decl(out: &mut Vec<DeclaredTool>, f: &Value) {
    let Some(name) = f.get("name").and_then(Value::as_str) else {
        return;
    };
    out.push(DeclaredTool {
        name: name.to_string(),
        description: f
            .get("description")
            .and_then(Value::as_str)
            .map(str::to_string),
        parameters_json: f.get("parameters").map(|p| p.to_string()),
    });
}
