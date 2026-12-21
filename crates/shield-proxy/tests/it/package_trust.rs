//! Packages a tool call installs or runs from a registry by name (D97,
//! `tool_guard.packages`), over HTTP, streaming and not: a name that
//! looks like a popular package (`toolguard.package_typosquat`), a place
//! packages come from that is not approved (`toolguard.package_source`),
//! a package that is not known in strict mode
//! (`toolguard.package_unknown`); and install commands in the code of an
//! answer, reported.

use crate::common::{base_yaml, parse_sse, CLIENT_KEY};

use std::convert::Infallible;
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use shield_config::Config;
use shield_core::{MemorySink, Registry};
use tokio::net::TcpListener;

/// Calls the scripted model makes: (name, arguments).
type Calls = Vec<(String, String)>;

/// The answer with `calls`; streamed, their arguments come in pieces of
/// seven characters.
async fn chat(calls: Calls, Json(body): Json<Value>) -> Response {
    let call = |i: usize, name: &str, args: &str| {
        json!({"index": i, "id": format!("r{i}"), "type": "function",
            "function": {"name": name, "arguments": args}})
    };
    if body["stream"] != json!(true) {
        let calls: Vec<Value> = calls
            .iter()
            .enumerate()
            .map(|(i, (n, a))| call(i, n, a))
            .collect();
        return Json(
            json!({"id":"c","object":"chat.completion","created":1,"model":"m",
            "choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":calls},
                "finish_reason":"tool_calls"}],
            "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}),
        )
        .into_response();
    }
    let chunk = |delta: Value, finish: Value| {
        format!(
            "data: {}\n\n",
            json!({"id":"c","object":"chat.completion.chunk","created":1,"model":"m",
                "choices":[{"index":0,"delta":delta,"finish_reason":finish}]})
        )
    };
    let mut events = Vec::new();
    for (i, (name, args)) in calls.iter().enumerate() {
        let chars: Vec<char> = args.chars().collect();
        let mut pieces = chars.chunks(7).map(|p| p.iter().collect::<String>());
        let first = pieces.next().unwrap_or_default();
        events.push(chunk(
            json!({"tool_calls":[call(i, name, &first)]}),
            Value::Null,
        ));
        events.extend(pieces.map(|p| {
            let next = json!({"index": i, "function": {"arguments": p}});
            chunk(json!({"tool_calls":[next]}), Value::Null)
        }));
    }
    events.push(chunk(json!({}), json!("tool_calls")));
    events.push("data: [DONE]\n\n".into());
    let stream = events
        .into_iter()
        .map(|e| Ok::<_, Infallible>(Bytes::from(e)));
    let body = Body::from_stream(futures::stream::iter(stream));
    ([("content-type", "text/event-stream")], body).into_response()
}

/// A shield in front of `app`, with `extra_yaml` appended to the
/// configuration: its chat completions URL and its event sink.
async fn shield(app: Router, extra_yaml: &str) -> (String, MemorySink) {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let yaml = base_yaml(up.local_addr().unwrap()) + extra_yaml;
    tokio::spawn(async move { axum::serve(up, app).await.unwrap() });
    let config = Config::from_yaml_str_with(&yaml, |_| None).expect("test config");
    let sink = MemorySink::new();
    let registry = Registry::new().with_sink(Arc::new(sink.clone()));
    let state = shield_proxy::AppState::new(Arc::new(config), registry).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/v1/chat/completions",
        listener.local_addr().unwrap()
    );
    tokio::spawn(async move {
        let never = std::future::pending::<()>();
        shield_proxy::serve(listener, state, None, never)
            .await
            .unwrap();
    });
    (url, sink)
}

/// The package findings recorded in `sink`, as `rule evidence`.
async fn package_findings(sink: &MemorySink) -> Vec<String> {
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    sink.events()
        .iter()
        .flat_map(|e| e.findings.iter())
        .filter(|f| f.rule_id.starts_with("toolguard.package_"))
        .map(|f| format!("{} {}", f.rule_id, f.evidence))
        .collect()
}

/// The finish reason and the package findings (`rule evidence`) of an
/// answer that runs `commands` in Bash, with `extra_yaml` appended to the
/// configuration; the same streamed and not.
async fn judge(extra_yaml: &str, commands: &[&str]) -> (String, Vec<String>) {
    let calls: Calls = commands
        .iter()
        .map(|c| ("Bash".to_string(), json!({ "command": c }).to_string()))
        .collect();
    let mut seen = Vec::new();
    for stream in [false, true] {
        let script = calls.clone();
        let app = Router::new().route(
            "/v1/chat/completions",
            post(move |body: Json<Value>| chat(script.clone(), body)),
        );
        let (url, sink) = shield(app, extra_yaml).await;
        let tools = [json!({"type":"function","function":{"name":"Bash",
            "parameters":{"type":"object"}}})];
        let resp = shield_proxy::tls::http_client_builder()
            .no_proxy()
            .build()
            .unwrap()
            .post(&url)
            .bearer_auth(CLIENT_KEY)
            .json(&json!({"model":"m","stream":stream,"tools":tools,
                "messages":[{"role":"user","content":"Set up the project."}]}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let text = resp.text().await.unwrap();
        let finish = |v: &Value| {
            v["choices"][0]["finish_reason"]
                .as_str()
                .map(str::to_string)
        };
        let finish = match stream {
            true => parse_sse(&text).0.iter().rev().find_map(finish),
            false => finish(&serde_json::from_str(&text).unwrap()),
        };
        let found = package_findings(&sink).await;
        seen.push((finish.unwrap_or_default(), found));
    }
    assert_eq!(seen[0], seen[1], "streamed and not");
    seen.remove(0)
}

const BLOCK: &str = "tool_guard:\n  packages:\n    typosquat: block\n";

#[tokio::test]
async fn a_lookalike_of_a_popular_package_is_flagged() {
    for (command, evidence) in [
        (
            "pip install reqeusts==2.32.0",
            r#"Bash: pypi "reqeusts" via pip (typosquat of the popular package "requests")"#,
        ),
        (
            "python3 -m pip install --user python3-dateutil",
            r#"Bash: pypi "python3-dateutil" via pip (typosquat of the popular package "python-dateutil")"#,
        ),
        (
            "cd web && npx --yes expresss",
            r#"Bash: npm "expresss" via npx (typosquat of the popular package "express")"#,
        ),
        (
            "sudo -E yarn add @typess/node",
            r#"Bash: npm "@typess/node" via yarn (typosquat of the popular scope "@types")"#,
        ),
        (
            "bash -c 'cargo add serde_jsn'",
            r#"Bash: crates "serde_jsn" via cargo (typosquat of the popular package "serde_json")"#,
        ),
    ] {
        // Alert by default: the answer goes through.
        let (finish, found) = judge("", &[command]).await;
        assert_eq!(finish, "tool_calls", "{command}");
        assert_eq!(
            found,
            [format!("toolguard.package_typosquat {evidence}")],
            "{command}"
        );
        let (finish, found) = judge(BLOCK, &[command]).await;
        assert_eq!(finish, "content_filter", "{command}");
        assert_eq!(found.len(), 1, "{found:?}");
    }
}

#[tokio::test]
async fn popular_allowed_and_unlisted_packages_pass() {
    let commands = [
        "pip install requests 'fastapi[all]' typing_extensions",
        "npm install --save-dev typescript @types/node",
        "cargo add serde-json tokio --features full",
        "pip install -r requirements.txt && npm ci",
        "npm i acme-widgets",
        "go install example.com/acme/reqeusts@latest",
    ];
    let (finish, found) = judge(BLOCK, &commands).await;
    assert_eq!((finish.as_str(), found), ("tool_calls", vec![]));
    let allowed = "tool_guard:
  packages:
    typosquat: block
    allowed:
      pypi: [Reqeusts]
      npm: ['@typess/*']
";
    let (finish, found) = judge(allowed, &["pip install reqeusts", "npm i @typess/node"]).await;
    assert_eq!((finish.as_str(), found), ("tool_calls", vec![]));
    let off = "tool_guard:\n  packages:\n    typosquat: off\n";
    let (finish, found) = judge(off, &["pip install reqeusts"]).await;
    assert_eq!((finish.as_str(), found), ("tool_calls", vec![]));
}

#[tokio::test]
async fn packages_from_unapproved_places_are_flagged() {
    let extra = "pip install --extra-index-url https://pypi.example.com/simple widget";
    let (finish, found) = judge("", &[extra]).await;
    assert_eq!(finish, "tool_calls");
    assert_eq!(
        found,
        [
            "toolguard.package_source Bash: pypi extra index via pip; a name on both the \
          extra and the main index can come from either (dependency confusion)"
        ]
    );
    let block = "tool_guard:\n  packages:\n    source: block\n";
    for command in [
        extra,
        "npm config set registry https://npm.example.com/ && npm i widget",
        "cat >> ~/.npmrc <<'EOF'\nregistry=https://npm.example.com/\nEOF",
        "pip install git+https://git.example.com/org/widget.git",
        "curl -sLo /tmp/w.tgz https://files.example.net/w.tgz && npm i /tmp/w.tgz",
    ] {
        let (finish, found) = judge(block, &[command]).await;
        assert_eq!(finish, "content_filter", "{command}");
        assert_eq!(found.len(), 1, "{command}: {found:?}");
        assert!(!found[0].contains("example"), "{found:?}");
    }
    let approved = "tool_guard:
  packages:
    source: block
    approved_sources: [pypi.example.com, 'git.example.com/org']
";
    let commands = [
        extra,
        "pip install git+https://git.example.com/org/widget.git",
        "pip install --index-url https://pypi.org/simple widget",
        "npm config set registry https://registry.npmjs.org/",
    ];
    let (finish, found) = judge(approved, &commands).await;
    assert_eq!((finish.as_str(), found), ("tool_calls", vec![]));
}

#[tokio::test]
async fn strict_mode_flags_packages_that_are_not_known() {
    let strict = "tool_guard:
  packages:
    require_known: block
    allowed:
      pypi: [acme-*]
      npm: ['@acme/*']
";
    let (finish, found) = judge(strict, &["pip install widgetry-internal requests"]).await;
    assert_eq!(finish, "content_filter");
    assert_eq!(
        found,
        [
            r#"toolguard.package_unknown Bash: pypi "widgetry-internal" via pip (neither popular nor allowed)"#
        ]
    );
    let known = ["pip install requests Acme_Billing", "npm i @acme/ui react"];
    let (finish, found) = judge(strict, &known).await;
    assert_eq!((finish.as_str(), found), ("tool_calls", vec![]));
    // Off by default.
    let (finish, found) = judge("", &["pip install widgetry-internal"]).await;
    assert_eq!((finish.as_str(), found), ("tool_calls", vec![]));
}

#[tokio::test]
async fn install_commands_in_answers_are_reported() {
    let text = "Install the client:\n\n```bash\npip install reqeusts\n```\n";
    let found = [
        r#"toolguard.package_typosquat answer: pypi "reqeusts" via pip (typosquat of the popular package "requests")"#,
    ];
    let block = "tool_guard:\n  packages:\n    typosquat: block\n";
    let reply = text.to_string();
    let app = Router::new().route(
        "/v1/chat/completions",
        post(move || {
            let reply = reply.clone();
            async move {
                Json(
                    json!({"id":"c","object":"chat.completion","created":1,"model":"m",
                    "choices":[{"index":0,"message":{"role":"assistant","content":reply},
                        "finish_reason":"stop"}],
                    "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}),
                )
            }
        }),
    );
    let (url, sink) = shield(app, block).await;
    let resp = shield_proxy::tls::http_client_builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(&url)
        .bearer_auth(CLIENT_KEY)
        .json(&json!({"model":"m",
            "messages":[{"role":"user","content":"How do I install the client?"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let v: Value = resp.json().await.unwrap();
    // Reported; the answer goes through as it is.
    assert_eq!(v["choices"][0]["message"]["content"], text);
    assert_eq!(v["choices"][0]["finish_reason"], "stop");
    assert_eq!(package_findings(&sink).await, found);

    // The Responses API, through the same checks.
    let h = crate::responses_common::start("", |y| y + block, |r| r).await;
    h.up.set_output(json!([{"type":"message","id":"m1","role":"assistant",
        "status":"completed","content":[{"type":"output_text","text":text}]}]));
    let (status, v) = h
        .create(json!({"model":"m","input":"How do I install the client?"}))
        .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["status"], "completed");
    assert_eq!(v["output"][0]["content"][0]["text"], text);
    assert_eq!(package_findings(&h.sink).await, found);
}
