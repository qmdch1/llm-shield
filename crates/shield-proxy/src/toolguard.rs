//! Tool-call guard (D51–D56): response-side checks of tool calls against the
//! tools the request declared (`InspectCtx::tools`).
//!
//! [`request_tools`] is called by the request path; keep its signature.

use std::sync::Arc;

use serde_json::{Map, Value};
use shield_core::{DeclaredTool, RequestTools, ToolChoiceSpec};

/// Extracts the declared tools and `tool_choice` of a (validated) request
/// body. Returns `None` when the request declares no tools/functions.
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
    if declared.is_empty() && choice == ToolChoiceSpec::Auto {
        return None;
    }
    Some(Arc::new(RequestTools {
        declared,
        choice,
        decoy: None,
    }))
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extracts_tools_and_choice() {
        let body = json!({
            "tools": [{"type": "function", "function": {"name": "get_weather",
                "description": "Weather", "parameters": {"type": "object"}}}],
            "tool_choice": {"type": "function", "function": {"name": "get_weather"}}
        });
        let t = request_tools(body.as_object().unwrap()).unwrap();
        assert!(t.is_declared("get_weather"));
        assert_eq!(t.choice, ToolChoiceSpec::Named("get_weather".into()));
        assert_eq!(
            t.declared[0].parameters_json.as_deref(),
            Some(r#"{"type":"object"}"#)
        );
    }

    #[test]
    fn none_without_tools() {
        let body = json!({"messages": []});
        assert!(request_tools(body.as_object().unwrap()).is_none());
        let body = json!({"tool_choice": "none"});
        assert_eq!(
            request_tools(body.as_object().unwrap()).unwrap().choice,
            ToolChoiceSpec::None
        );
    }
}
