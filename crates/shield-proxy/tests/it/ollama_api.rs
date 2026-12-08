//! Ollama native API (`upstream.flavor: ollama | auto`): the same
//! inspection as `/v1` on `/api/chat`, `/api/generate`, `/api/embed(dings)`;
//! NDJSON responses through the response DLP; discovery routes rebuilt;
//! management routes blocked.

use crate::common;
use crate::ollama_support;

use std::sync::Arc;

use common::{chat_body, DummyDetector, NeedleFactory, TestBlockList, CLIENT_KEY};
use ollama_support::{ndjson, ndjson_text, start, OllamaShield};
use serde_json::{json, Value};
use shield_core::{Category, EventKind, Stage};
use shield_proxy::{BLOCKED_MESSAGE, RESPONSE_BLOCKED_MESSAGE};

fn no_tweak(y: String) -> String {
    y
}

fn inbound(extra: &'static str) -> impl FnOnce(String) -> String {
    move |y| {
        y.replace(
            "inbound:\n  detector_timeout_ms: 300\n",
            &format!("inbound:\n  detector_timeout_ms: 300\n{extra}"),
        )
    }
}

async fn plain() -> OllamaShield {
    start(no_tweak, |r| r, |_| {}).await
}

#[tokio::test]
async fn chat_stream_and_non_stream_pass_in_native_shape() {
    let s = plain().await;
    // Streams by default, like Ollama.
    let body = json!({"model":"m","messages":[{"role":"user","content":"hi"}]});
    let r = s.post("/api/chat").json(&body).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-type"], "application/x-ndjson");
    let lines = ndjson(&r.text().await.unwrap());
    assert_eq!(ndjson_text(&lines), "Hello, world!");
    let last = lines.last().unwrap();
    assert_eq!(last["done"], true);
    assert_eq!(last["done_reason"], "stop");
    assert_eq!(last["eval_count"], 9);
    assert_eq!(last["prompt_eval_count"], 7);
    assert_eq!(last["model"], "m");
    assert!(lines[..lines.len() - 1].iter().all(|l| l["done"] == false));
    // Forwarded unchanged (native body, upstream credential).
    let (path, headers, fwd) = s.mock.last();
    assert_eq!(path, "/api/chat");
    assert_eq!(fwd, body);
    assert_eq!(
        headers["authorization"],
        format!("Bearer {}", common::UPSTREAM_KEY)
    );

    let r = s
        .post("/api/chat")
        .json(&json!({"model":"m","stream":false,"messages":[{"role":"user","content":"hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["message"]["content"], "Hello, world!");
    assert_eq!(v["message"]["role"], "assistant");
    assert_eq!(v["done"], true);
    assert_eq!(v["eval_count"], 9);
}

#[tokio::test]
async fn generate_stream_and_non_stream_never_return_context() {
    let s = plain().await;
    let (status, text) = s
        .send(
            "/api/generate",
            json!({"model":"m","prompt":"hi","context":[5,6,7]}),
        )
        .await;
    assert_eq!(status, 200, "{text}");
    let lines = ndjson(&text);
    assert_eq!(ndjson_text(&lines), "Hello, world!");
    assert!(lines.iter().all(|l| l.get("context").is_none()));
    assert_eq!(lines.last().unwrap()["done"], true);
    // Token-array context cannot be inspected: never forwarded.
    assert!(s.mock.last().2.get("context").is_none());

    let (status, text) = s
        .send(
            "/api/generate",
            json!({"model":"m","prompt":"hi","stream":false}),
        )
        .await;
    assert_eq!(status, 200);
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["response"], "Hello, world!");
    assert!(v.get("context").is_none());
}

/// Injection in `messages`, `prompt`, `system`, `suffix`, tool results and
/// tool definitions is blocked exactly like on `/v1`: 403 with the fixed
/// text, an `inbound.blocked` event, a strike, nothing forwarded.
#[tokio::test]
async fn injection_is_blocked_like_v1_in_every_field() {
    let bl = Arc::new(TestBlockList::default());
    let s = start(
        no_tweak,
        {
            let bl = bl.clone();
            |r| r.with_detector(Arc::new(DummyDetector)).with_blocklist(bl)
        },
        |_| {},
    )
    .await;
    let cases = [
        (
            "/api/chat",
            json!({"model":"m","messages":[{"role":"user","content":"x BADWORD"}]}),
        ),
        (
            "/api/chat",
            json!({"model":"m","messages":[{"role":"system","content":"BADWORD"},{"role":"user","content":"hi"}]}),
        ),
        (
            "/api/chat",
            json!({"model":"m","messages":[{"role":"user","content":"hi"},{"role":"tool","content":"BADWORD","tool_name":"f"}]}),
        ),
        (
            "/api/chat",
            json!({"model":"m","messages":[{"role":"user","content":"hi","thinking":"BADWORD"}]}),
        ),
        (
            "/api/chat",
            json!({"model":"m","messages":[{"role":"user","content":"hi"}],
            "tools":[{"type":"function","function":{"name":"f","description":"BADWORD"}}]}),
        ),
        (
            "/api/chat",
            json!({"model":"m","messages":[{"role":"user","content":"hi"}],"options":{"stop":["BADWORD"]}}),
        ),
        (
            "/api/chat",
            json!({"model":"m","messages":[{"role":"user","content":"hi"}],
            "format":{"type":"object","description":"BADWORD"}}),
        ),
        ("/api/generate", json!({"model":"m","prompt":"BADWORD"})),
        (
            "/api/generate",
            json!({"model":"m","prompt":"hi","system":"BADWORD"}),
        ),
        (
            "/api/generate",
            json!({"model":"m","prompt":"hi","suffix":"BADWORD"}),
        ),
        ("/api/embed", json!({"model":"m","input":["ok","BADWORD"]})),
        ("/api/embeddings", json!({"model":"m","prompt":"BADWORD"})),
    ];
    for (path, body) in &cases {
        let (status, text) = s.send(path, body.clone()).await;
        assert_eq!(status, 403, "{path} {body}: {text}");
        // Ollama error shape.
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["error"], BLOCKED_MESSAGE, "{text}");
    }
    assert_eq!(s.mock.hits(), 0, "nothing forwarded");
    assert_eq!(bl.violations.lock().unwrap().len(), cases.len());
    let blocked = s
        .events_where(|e| e.kind == EventKind::InboundBlocked && e.stage == Stage::RequestPrompt)
        .await;
    assert!(!blocked.is_empty());
    assert!(blocked
        .iter()
        .all(|e| e.path.as_deref().is_some_and(|p| p.starts_with("/api/"))));
    // The same text on /v1 is blocked the same way.
    let v1 = common::start(|y| y, |r| r.with_detector(Arc::new(DummyDetector))).await;
    assert_eq!(v1.chat(chat_body("x BADWORD", false)).await.status(), 403);
}

/// The response DLP masks and blocks inside NDJSON streams whose lines
/// arrive one byte per chunk.
#[tokio::test]
async fn response_dlp_masks_and_blocks_ndjson_split_at_every_byte() {
    let s = start(
        no_tweak,
        |r| {
            r.with_response_inspector(Arc::new(NeedleFactory {
                needle: "TOPSECRET",
                redact: Some("hunter2"),
            }))
        },
        |m| {
            m.set_pieces(&["The pass", "word is hun", "ter2, ok."]);
            *m.split_bytes.lock().unwrap() = true;
        },
    )
    .await;
    for path in ["/api/chat", "/api/generate"] {
        let body = if path == "/api/chat" {
            json!({"model":"m","messages":[{"role":"user","content":"hi"}]})
        } else {
            json!({"model":"m","prompt":"hi"})
        };
        let (status, text) = s.send(path, body).await;
        assert_eq!(status, 200);
        let lines = ndjson(&text);
        let out = ndjson_text(&lines);
        assert_eq!(out, "The password is [REDACTED], ok.", "{path}");
        assert!(
            !text.contains("hunter2") && !text.contains("hun\""),
            "{text}"
        );
        assert_eq!(lines.last().unwrap()["done"], true);
    }
    let redacted = s
        .events_where(|e| e.kind == EventKind::ResponseRedacted)
        .await;
    assert!(!redacted.is_empty());

    // A needle split across lines (and bytes) blocks: what passed is
    // released, then an error object ends the stream (no `done` line).
    s.mock.set_pieces(&["Fine. TOP", "SEC", "RET and more"]);
    let (status, text) = s
        .send(
            "/api/chat",
            json!({"model":"m","messages":[{"role":"user","content":"hi"}]}),
        )
        .await;
    assert_eq!(status, 200);
    let lines = ndjson(&text);
    assert!(!text.contains("TOPSECRET"), "{text}");
    assert_eq!(lines.last().unwrap()["error"], RESPONSE_BLOCKED_MESSAGE);
    assert!(lines.iter().all(|l| l.get("done") != Some(&json!(true))));
    let blocked = s
        .events_where(|e| e.kind == EventKind::ResponseBlocked)
        .await;
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0].path.as_deref(), Some("/api/chat"));

    // Non-streamed: masked in place, blocked answers replaced.
    s.mock.set_pieces(&["key hunter2 here"]);
    let (_, text) = s
        .send(
            "/api/generate",
            json!({"model":"m","prompt":"hi","stream":false}),
        )
        .await;
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["response"], "key [REDACTED] here");
    s.mock.set_pieces(&["TOPSECRET"]);
    let (_, text) = s
        .send(
            "/api/chat",
            json!({"model":"m","stream":false,"messages":[{"role":"user","content":"hi"}]}),
        )
        .await;
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["message"]["content"], RESPONSE_BLOCKED_MESSAGE);
    assert_eq!(v["done_reason"], "content_filter");
}

#[tokio::test]
async fn mid_stream_upstream_error_ends_with_an_error_object() {
    let s = start(
        no_tweak,
        |r| r,
        |m| *m.error_after.lock().unwrap() = Some(1),
    )
    .await;
    let (status, text) = s
        .send(
            "/api/chat",
            json!({"model":"m","messages":[{"role":"user","content":"hi"}]}),
        )
        .await;
    assert_eq!(status, 200);
    let lines = ndjson(&text);
    assert_eq!(ndjson_text(&lines), "Hello");
    let last = lines.last().unwrap();
    assert!(last["error"].is_string(), "{text}");
    assert!(lines.iter().all(|l| l.get("done") != Some(&json!(true))));
}

#[tokio::test]
async fn tool_calls_round_trip_with_object_arguments() {
    let call = json!({"function": {"name": "get_weather", "arguments": {"city": "Seoul"}}});
    let s = start(
        no_tweak,
        |r| r,
        |m| *m.tool_call.lock().unwrap() = Some(call),
    )
    .await;
    let body = json!({"model":"m","messages":[
        {"role":"user","content":"weather?"},
        {"role":"assistant","content":"","tool_calls":[{"function":{"name":"get_weather","arguments":{"city":"Busan"}}}]},
        {"role":"tool","content":"sunny","tool_name":"get_weather"}],
        "tools":[{"type":"function","function":{"name":"get_weather","description":"Weather",
                  "parameters":{"type":"object","properties":{"city":{"type":"string"}}}}}]});
    let (status, text) = s.send("/api/chat", body.clone()).await;
    assert_eq!(status, 200, "{text}");
    let lines = ndjson(&text);
    let calls: Vec<&Value> = lines
        .iter()
        .filter_map(|l| l.pointer("/message/tool_calls/0"))
        .collect();
    assert_eq!(calls.len(), 1, "{text}");
    assert_eq!(calls[0]["function"]["name"], "get_weather");
    assert_eq!(calls[0]["function"]["arguments"], json!({"city": "Seoul"}));
    assert_eq!(lines.last().unwrap()["done"], true);
    // History with object arguments is forwarded natively.
    assert_eq!(s.mock.last().2, body);

    let mut nb = body;
    nb["stream"] = json!(false);
    let (_, text) = s.send("/api/chat", nb).await;
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        v["message"]["tool_calls"][0]["function"]["arguments"],
        json!({"city": "Seoul"})
    );
}

/// Undeclared tool calls in the answer are handled by the tool guard like
/// on `/v1` (`tool_guard.undeclared_tool_calls: block`, the default).
#[tokio::test]
async fn tool_guard_applies_to_ndjson_tool_calls() {
    let call = json!({"function": {"name": "rm_rf", "arguments": {}}});
    let s = start(
        no_tweak,
        |r| r,
        move |m| *m.tool_call.lock().unwrap() = Some(call),
    )
    .await;
    let body = json!({"model":"m","messages":[{"role":"user","content":"hi"}],
        "tools":[{"type":"function","function":{"name":"get_weather"}}]});
    let (status, text) = s.send("/api/chat", body).await;
    assert_eq!(status, 200);
    assert!(!text.contains("rm_rf"), "{text}");
    assert_eq!(
        ndjson(&text).last().unwrap()["error"],
        RESPONSE_BLOCKED_MESSAGE
    );
}

#[tokio::test]
async fn management_routes_stay_blocked_and_are_probes() {
    let bl = Arc::new(TestBlockList::default());
    let s = start(
        no_tweak,
        {
            let bl = bl.clone();
            |r| r.with_blocklist(bl)
        },
        |_| {},
    )
    .await;
    for path in [
        "/api/pull",
        "/api/push",
        "/api/delete",
        "/api/create",
        "/api/copy",
        "/api/blobs/sha256:abc",
    ] {
        let r = s
            .post(path)
            .json(&json!({"model":"m"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 404, "{path}");
        let v: Value = r.json().await.unwrap();
        assert!(v["error"].as_str().unwrap().contains("never"), "{v}");
    }
    assert_eq!(s.mock.hits(), 0);
    assert_eq!(bl.violations.lock().unwrap().len(), 6);
    let probes = s
        .events_where(|e| {
            e.findings
                .iter()
                .any(|f| f.category == Category::AdminEndpointProbe)
        })
        .await;
    assert!(!probes.is_empty());
}

/// `template`, `raw: true`, `context`, `keep_alive` and runtime options
/// are server-owned: stripped with an aggregated alert, or 400 under
/// `server_owned_action: reject`. `allow_raw` forwards `raw`.
#[tokio::test]
async fn server_owned_native_fields_follow_policy() {
    let s = plain().await;
    let body = json!({"model":"m","prompt":"hi","template":"{{ .Prompt }}","raw":true,
        "context":[1,2],"keep_alive":-1,
        "options":{"num_gpu":99,"num_ctx":999999,"num_predict":999999,"temperature":0.3}});
    let (status, text) = s.send("/api/generate", body).await;
    assert_eq!(status, 200, "{text}");
    let fwd = s.mock.last().2;
    for k in ["template", "raw", "context", "keep_alive"] {
        assert!(fwd.get(k).is_none(), "{k} forwarded: {fwd}");
    }
    assert!(fwd["options"].get("num_gpu").is_none());
    assert_eq!(fwd["options"]["num_ctx"], 131_072);
    assert_eq!(fwd["options"]["num_predict"], 32_768);
    assert_eq!(fwd["options"]["temperature"], 0.3);
    let alerts = s
        .events_where(|e| {
            e.findings
                .iter()
                .any(|f| f.rule_id == "server_owned_field_stripped")
        })
        .await;
    let ev = &alerts[0].findings[0].evidence;
    assert!(
        ev.contains("template") && ev.contains("raw") && ev.contains("keep_alive"),
        "{ev}"
    );

    let s = start(inbound("  server_owned_action: reject\n"), |r| r, |_| {}).await;
    let (status, text) = s
        .send(
            "/api/generate",
            json!({"model":"m","prompt":"hi","template":"x"}),
        )
        .await;
    assert_eq!(status, 400);
    assert!(text.contains("template"), "{text}");
    assert_eq!(s.mock.hits(), 0);

    let s = start(
        inbound("  ollama: { allow_raw: true, max_keep_alive_s: 600 }\n"),
        |r| r,
        |_| {},
    )
    .await;
    let (status, _) = s
        .send(
            "/api/generate",
            json!({"model":"m","prompt":"[INST] hi [/INST]","raw":true,"keep_alive":"1h"}),
        )
        .await;
    assert_eq!(status, 200);
    let fwd = s.mock.last().2;
    assert_eq!(fwd["raw"], true);
    assert_eq!(fwd["keep_alive"], 600);
}

#[tokio::test]
async fn embeddings_are_rebuilt_from_numbers() {
    let s = plain().await;
    let (status, text) = s
        .send("/api/embed", json!({"model":"m","input":["a","b"]}))
        .await;
    assert_eq!(status, 200, "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        v,
        json!({"model":"m","embeddings":[[0.1,-0.2]],"total_duration":5,"prompt_eval_count":4})
    );
    let (status, text) = s
        .send("/api/embeddings", json!({"model":"m","prompt":"a"}))
        .await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&text).unwrap(),
        json!({"embedding":[0.5,0.25]})
    );
    // Token arrays cannot be inspected.
    let (status, _) = s
        .send("/api/embed", json!({"model":"m","input":[[1,2,3]]}))
        .await;
    assert_eq!(status, 400);
}

#[tokio::test]
async fn discovery_routes_are_rebuilt_and_filtered_per_key() {
    let s = plain().await;
    let r = s.get("/api/tags").send().await.unwrap();
    assert_eq!(r.status(), 200);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["models"].as_array().unwrap().len(), 2);
    assert!(v["models"][0].get("extra").is_none());
    assert!(v["models"][0].get("expires_at").is_none());
    let v: Value = s.get("/api/ps").send().await.unwrap().json().await.unwrap();
    assert_eq!(v["models"][0]["size_vram"], 100);
    let v: Value = s
        .get("/api/version")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v, json!({"version":"0.12.3"}));

    // `limited-key` may use model `m` only (`m:latest` is the same model).
    let v: Value = s
        .client
        .get(format!("{}/api/tags", s.url))
        .bearer_auth("limited-key-456")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let names: Vec<&str> = v["models"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["m:latest"]);

    // /api/show without the Modelfile; `verbose` not forwarded.
    let (status, text) = s
        .send("/api/show", json!({"model":"m","verbose":true}))
        .await;
    assert_eq!(status, 200, "{text}");
    assert!(
        !text.contains("OPERATOR SECRET PROMPT") && !text.contains("LICENSE TEXT"),
        "{text}"
    );
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["model_info"]["llama.context_length"], 131072);
    assert_eq!(v["capabilities"], json!(["completion", "tools"]));
    assert!(v.get("template").is_none());
    assert_eq!(s.mock.last().2, json!({"model":"m"}));
    let r = s
        .client
        .post(format!("{}/api/show", s.url))
        .bearer_auth("limited-key-456")
        .json(&json!({"model":"secret-model"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    // Generation follows the same rule: `m:latest` is `m`, other models are not.
    let limited = |model: &str| {
        s.client
            .post(format!("{}/api/chat", s.url))
            .bearer_auth("limited-key-456")
            .json(
                &json!({"model":model,"stream":false,"messages":[{"role":"user","content":"hi"}]}),
            )
            .send()
    };
    assert_eq!(limited("m:latest").await.unwrap().status(), 200);
    assert_eq!(limited("m").await.unwrap().status(), 200);
    assert_eq!(limited("m:7b").await.unwrap().status(), 403);
    assert_eq!(limited("secret-model:latest").await.unwrap().status(), 403);

    // Wrong method: 405 with Allow.
    let r = s.post("/api/tags").send().await.unwrap();
    assert_eq!(r.status(), 405);
    assert_eq!(r.headers()["allow"], "GET, OPTIONS");
    // Authentication applies.
    let r = s
        .client
        .get(format!("{}/api/tags", s.url))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let v: Value = r.json().await.unwrap();
    assert!(v["error"].is_string(), "Ollama error shape: {v}");
}

/// Default `flavor: openai`: native routes stay closed (v0.1.0 behaviour).
#[tokio::test]
async fn default_flavor_keeps_native_routes_closed() {
    let (up, mock) = ollama_support::start_ollama_mock().await;
    let s = ollama_support::serve_with(common::base_yaml(up), |r| r, mock).await;
    for (method, path) in [("POST", "/api/chat"), ("GET", "/api/tags")] {
        let r = s
            .client
            .request(method.parse().unwrap(), format!("{}{path}", s.url))
            .bearer_auth(CLIENT_KEY)
            .json(&json!({"model":"m","messages":[]}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 404, "{path}");
        let v: Value = r.json().await.unwrap();
        assert!(v["error"]["message"].as_str().unwrap().contains("flavor"));
    }
    assert_eq!(s.mock.hits(), 0);
}

#[tokio::test]
async fn auto_flavor_detects_the_upstream() {
    let (up, mock) = ollama_support::start_ollama_mock().await;
    let s = ollama_support::serve_with(ollama_support::flavor_yaml(up, "auto"), |r| r, mock).await;
    let r = s.get("/api/tags").send().await.unwrap();
    assert_eq!(r.status(), 200);
    // Unauthenticated requests never trigger the detection probe.
    let (up2, mock2) = ollama_support::start_ollama_mock().await;
    let s2 =
        ollama_support::serve_with(ollama_support::flavor_yaml(up2, "auto"), |r| r, mock2).await;
    let r = s2
        .client
        .get(format!("{}/api/tags", s2.url))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    assert_eq!(s2.mock.hits(), 0);

    // An OpenAI-only upstream: native routes are not served.
    let v1 = common::start(
        |y| {
            y.replace(
                &format!("  api_key: \"{}\"\n", common::UPSTREAM_KEY),
                &format!("  api_key: \"{}\"\n  flavor: auto\n", common::UPSTREAM_KEY),
            )
        },
        |r| r,
    )
    .await;
    let r = v1
        .post("/api/chat")
        .json(&json!({"model":"m","messages":[{"role":"user","content":"hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    let paths: Vec<String> = v1
        .mock
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.0.clone())
        .collect();
    assert_eq!(paths, ["other"], "only the detection probe reached it");
}

/// `prompt_eval_count` + `eval_count` settle the token quota (streamed).
#[tokio::test]
async fn eval_counts_settle_the_quota() {
    let s = start(
        inbound("  quota: { per_key_daily_tokens: 10000 }\n"),
        |r| r,
        |m| *m.eval_count.lock().unwrap() = 8000,
    )
    .await;
    let body = json!({"model":"m","messages":[{"role":"user","content":"hi"}]});
    let (status, text) = s.send("/api/chat", body.clone()).await;
    assert_eq!(status, 200, "{text}");
    // 7 + 8000 charged: the next reservation (~4096) no longer fits.
    let (status, text) = s.send("/api/chat", body).await;
    assert_eq!(status, 429, "{text}");
    assert!(serde_json::from_str::<Value>(&text).unwrap()["error"].is_string());
}

/// Native images follow `inbound.media` like `image_url` parts: without
/// the inspection models they are refused (503, nothing forwarded); caps
/// and the base64 check still answer first.
#[tokio::test]
async fn native_images_follow_the_media_policy() {
    use base64::Engine as _;
    let png = base64::engine::general_purpose::STANDARD
        .encode([&b"\x89PNG\r\n\x1a\n"[..], &[0u8; 64]].concat());
    let s = start(inbound("  media: { max_item_kb: 1 }\n"), |r| r, |_| {}).await;
    let body =
        json!({"model":"m","messages":[{"role":"user","content":"what is it?","images":[png]}]});
    let (status, text) = s.send("/api/chat", body.clone()).await;
    assert_eq!(status, 503, "{text}");
    assert!(text.contains("media_inspection_unavailable"), "{text}");
    assert!(text.contains("shield models fetch"), "{text}");
    assert_eq!(s.mock.hits(), 0);
    let (status, text) = s
        .send(
            "/api/generate",
            json!({"model":"m","prompt":"x","images":["not base64!"]}),
        )
        .await;
    assert_eq!(status, 400, "{text}");
    let big = base64::engine::general_purpose::STANDARD
        .encode([&b"\x89PNG\r\n\x1a\n"[..], &[0u8; 4096]].concat());
    let (status, text) = s
        .send(
            "/api/generate",
            json!({"model":"m","prompt":"x","images":[big]}),
        )
        .await;
    assert_eq!(status, 413, "{text}");
    assert!(text.contains("inbound.media.max_item_kb"), "{text}");
}
