use crate::common;

use std::sync::Arc;

use common::*;
use serde_json::{json, Value};
use shield_core::{Category, EventKind, Stage};

fn no_tweak(y: String) -> String {
    y
}

#[tokio::test]
async fn passthrough_non_stream() {
    let s = start(no_tweak, |r| r.with_detector(Arc::new(DummyDetector))).await;
    let resp = s.chat(chat_body("hello there", false)).await;
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().get("x-request-id").is_some());
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["choices"][0]["message"]["content"], "Hello, world!");
    assert!(
        v["choices"][0].get("logprobs").is_none(),
        "logprobs must be stripped"
    );

    let (_, headers, body) = s.mock.last();
    assert_eq!(
        headers.get("authorization").unwrap(),
        &format!("Bearer {UPSTREAM_KEY}"),
        "client key must be replaced by the internal upstream key"
    );
    assert!(headers.get("x-request-id").is_some());
    // A missing max_tokens is no longer inserted (reasoning models need the
    // server default; `params.insert_max_tokens` restores it).
    assert!(body.get("max_tokens").is_none(), "max_tokens not inserted");
    assert!(s.sink.events().is_empty());
}

#[tokio::test]
async fn passthrough_stream() {
    let s = start(no_tweak, |r| r.with_detector(Arc::new(DummyDetector))).await;
    let resp = s.chat(chat_body("hi", true)).await;
    assert_eq!(resp.status(), 200);
    assert!(resp.headers()["content-type"]
        .to_str()
        .unwrap()
        .starts_with("text/event-stream"));
    let text = resp.text().await.unwrap();
    let (chunks, done) = parse_sse(&text);
    assert!(done);
    assert_eq!(delta_text(&chunks), "Hello, world!");
    assert_eq!(
        chunks.last().unwrap()["choices"][0]["finish_reason"],
        "stop"
    );
}

#[tokio::test]
async fn passthrough_stream_with_holdback_inspector() {
    let s = start(no_tweak, |r| {
        r.with_response_inspector(Arc::new(NeedleFactory {
            needle: "SECRET",
            redact: None,
        }))
    })
    .await;
    s.mock.set_pieces(&["a", "bc", "defgh", "ijklmnop", "q"]);
    let text = s.chat(chat_body("hi", true)).await.text().await.unwrap();
    let (chunks, done) = parse_sse(&text);
    assert!(done);
    assert_eq!(
        delta_text(&chunks),
        "abcdefghijklmnopq",
        "held-back text flushed at finish"
    );
}

#[tokio::test]
async fn auth_failure() {
    let bl = Arc::new(TestBlockList::default());
    let s = start(no_tweak, {
        let bl = bl.clone();
        |r| r.with_blocklist(bl)
    })
    .await;
    let resp = s
        .client
        .post(format!("{}/v1/chat/completions", s.url))
        .bearer_auth("wrong-key")
        .json(&chat_body("hi", false))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["error"]["code"], "invalid_api_key");
    let resp = s
        .client
        .post(format!("{}/v1/chat/completions", s.url))
        .json(&chat_body("hi", false))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    assert_eq!(
        *bl.auth_failures.lock().unwrap(),
        2,
        "auth failure hook called"
    );
    assert_eq!(s.mock.hits(), 0);
    let evs = s
        .events_where(|e| {
            e.findings
                .iter()
                .any(|f| f.category == Category::AuthFailure)
        })
        .await;
    // Repeated 401s from one address are aggregated (OPS-1).
    assert_eq!(evs.len(), 1);
}

#[tokio::test]
async fn rate_limit_per_key() {
    let s = start(|y| y.replace("per_key_rpm: 1000", "per_key_rpm: 2"), |r| r).await;
    let get = || {
        s.client
            .get(format!("{}/v1/models", s.url))
            .bearer_auth(CLIENT_KEY)
            .send()
    };
    assert_eq!(get().await.unwrap().status(), 200);
    assert_eq!(get().await.unwrap().status(), 200);
    let resp = get().await.unwrap();
    assert_eq!(resp.status(), 429);
    assert!(resp.headers().get("retry-after").is_some());
    let evs = s
        .events_where(|e| e.findings.iter().any(|f| f.category == Category::RateLimit))
        .await;
    assert_eq!(evs.len(), 1);
}

// `per_ip_rpm` limits requests without credentials and failed
// authentication; valid keys only meet the (default 10x) credentialed
// ceiling, so many users behind one address are not throttled together.
#[tokio::test]
async fn rate_limit_per_ip_before_auth() {
    let s = start(|y| y.replace("per_ip_rpm: 1000", "per_ip_rpm: 1"), |r| r).await;
    let get = |key: &'static str| {
        s.client
            .get(format!("{}/v1/models", s.url))
            .bearer_auth(key)
            .send()
    };
    for _ in 0..3 {
        assert_eq!(get(CLIENT_KEY).await.unwrap().status(), 200);
    }
    assert_eq!(get("bad").await.unwrap().status(), 401);
    assert_eq!(get("bad").await.unwrap().status(), 429);
    let anon = s
        .client
        .get(format!("{}/v1/models", s.url))
        .send()
        .await
        .unwrap();
    assert_eq!(anon.status(), 429, "no credentials: per-IP bucket");
    assert_eq!(get(CLIENT_KEY).await.unwrap().status(), 200);
}

#[tokio::test]
async fn models_filtered_by_key_rbac() {
    let s = start(no_tweak, |r| r).await;
    let v: Value = s
        .client
        .get(format!("{}/v1/models", s.url))
        .bearer_auth("limited-key-456")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ids: Vec<&str> = v["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["m"]);
    // and a disallowed model is refused
    let resp = s
        .client
        .post(format!("{}/v1/chat/completions", s.url))
        .bearer_auth("limited-key-456")
        .json(&json!({"model":"secret-model","messages":[{"role":"user","content":"hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
}

#[tokio::test]
async fn path_not_allowed_and_admin_probe() {
    let bl = Arc::new(TestBlockList::default());
    let s = start(no_tweak, {
        let bl = bl.clone();
        |r| r.with_blocklist(bl)
    })
    .await;
    // Health / discovery paths polled by front-ends (Ollama provider) and
    // unknown paths are a plain 404 (`path_not_allowed`), never a strike;
    // management endpoints and scanner targets are probes (OPS-3).
    for (method, path) in [
        ("POST", "/api/pull"),
        ("GET", "/metrics"),
        ("GET", "/.env"),
        ("GET", "/api/tags"),
        ("POST", "/api/delete"),
        ("GET", "/health"),
    ] {
        let resp = s
            .client
            .request(method.parse().unwrap(), format!("{}{}", s.url, path))
            .bearer_auth(CLIENT_KEY)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 404, "{path}");
    }
    let resp = s
        .client
        .get(format!("{}/random", s.url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
    // wrong method on an allowed path
    let resp = s
        .client
        .get(format!("{}/v1/chat/completions", s.url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 405);

    assert_eq!(s.mock.hits(), 0, "nothing reaches the upstream");
    let probes = s
        .events_where(|e| {
            e.findings
                .iter()
                .any(|f| f.category == Category::AdminEndpointProbe)
        })
        .await;
    // One event per address per window; every probe is still a violation.
    assert_eq!(probes.len(), 1);
    assert_eq!(probes[0].kind, EventKind::InboundBlocked);
    assert_eq!(probes[0].stage, Stage::Transport);
    assert_eq!(
        bl.violations.lock().unwrap().len(),
        3,
        "probes count as violations"
    );
    let other = s
        .events_where(|e| {
            e.findings
                .iter()
                .any(|f| f.category == Category::PathNotAllowed)
        })
        .await;
    assert_eq!(other.len(), 1);
}

/// Health / discovery polls are `path_not_allowed` at `info` (no strike);
/// other unknown paths stay `low`.
#[tokio::test]
async fn discovery_paths_are_info_unknown_paths_low() {
    for (path, want) in [
        ("/api/tags", shield_core::Severity::Info),
        ("/random", shield_core::Severity::Low),
    ] {
        let bl = Arc::new(TestBlockList::default());
        let s = start(no_tweak, {
            let bl = bl.clone();
            |r| r.with_blocklist(bl)
        })
        .await;
        let resp = s
            .client
            .get(format!("{}{path}", s.url))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 404, "{path}");
        let evs = s
            .events_where(|e| {
                e.findings
                    .iter()
                    .any(|f| f.category == Category::PathNotAllowed)
            })
            .await;
        assert_eq!(evs.len(), 1, "{path}");
        assert_eq!(evs[0].severity, want, "{path}");
        assert!(
            bl.violations.lock().unwrap().is_empty(),
            "{path}: no strike"
        );
    }
}

#[tokio::test]
async fn path_allowlist_from_config() {
    let s = start(
        |y| y + "  allowed_paths: [\"/v1/chat/completions\"]\n",
        |r| r,
    )
    .await;
    let resp = s
        .post("/v1/embeddings")
        .json(&json!({"model":"e","input":"x"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
}

#[tokio::test]
async fn body_too_large() {
    let s = start(|y| y + "  max_body_kb: 1\n", |r| r).await;
    let big = "x".repeat(4096);
    let resp = s.chat(chat_body(&big, false)).await;
    assert_eq!(resp.status(), 413);
    // chunked body without Content-Length
    let stream = futures::stream::iter(vec![Ok::<_, std::io::Error>(bytes::Bytes::from(
        serde_json::to_vec(&chat_body(&big, false)).unwrap(),
    ))]);
    let resp = s
        .post("/v1/chat/completions")
        .header("content-type", "application/json")
        .body(reqwest::Body::wrap_stream(stream))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 413);
    assert_eq!(s.mock.hits(), 0);
}

#[tokio::test]
async fn denied_param_and_strict_json() {
    let s = start(no_tweak, |r| r).await;
    // `logprobs` is allowed by default now (responses still strip it,
    // checked in tests/ops_request.rs); `logit_bias` stays denied.
    let mut body = chat_body("hi", false);
    body["logit_bias"] = json!({"123": 100});
    let resp = s.chat(body).await;
    assert_eq!(resp.status(), 400);
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["error"]["code"], "parameter_not_allowed");
    let mut body = chat_body("hi", false);
    body["logit_bias"] = json!({"7": -100});
    assert_eq!(s.chat(body).await.status(), 400);

    // duplicate keys
    let resp = s
        .post("/v1/chat/completions")
        .header("content-type", "application/json")
        .body(r#"{"model":"m","messages":[{"role":"user","content":"a","content":"b"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    // unknown top-level field: stripped by default now (400 only with
    // `unknown_fields: reject`), see tests/ops_request.rs
    // wrong content type
    let resp = s
        .post("/v1/chat/completions")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 415);

    assert_eq!(s.mock.hits(), 0);
    let evs = s
        .events_where(|e| e.findings.iter().any(|f| f.rule_id == "denied_parameter"))
        .await;
    assert_eq!(evs.len(), 2);
}

#[tokio::test]
async fn detector_blocks_request() {
    let bl = Arc::new(TestBlockList::default());
    let s = start(no_tweak, {
        let bl = bl.clone();
        |r| r.with_detector(Arc::new(DummyDetector)).with_blocklist(bl)
    })
    .await;
    let resp = s.chat(chat_body("please BADWORD now", false)).await;
    assert_eq!(resp.status(), 403);
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["error"]["message"], shield_proxy::BLOCKED_MESSAGE);
    let raw = v.to_string();
    assert!(
        !raw.contains("dummy") && !raw.contains("BADWORD"),
        "reason must not leak"
    );
    assert_eq!(s.mock.hits(), 0);

    let evs = s
        .events_where(|e| e.kind == EventKind::InboundBlocked)
        .await;
    assert_eq!(evs.len(), 1);
    let ev = &evs[0];
    assert!(!ev.shadow);
    assert_eq!(ev.findings[0].rule_id, "dummy_badword");
    assert_eq!(ev.findings[0].stage, Stage::RequestPrompt);
    assert_eq!(ev.source.key_id.as_deref(), Some("test-key"));
    assert_eq!(ev.model.as_deref(), Some("m"));
    assert!(ev.request_id.is_some());
    assert_eq!(bl.violations.lock().unwrap().len(), 1);

    // tool-result stage is inspected as well
    let resp = s
        .chat(json!({"model":"m","messages":[
            {"role":"user","content":"summarize"},
            {"role":"tool","tool_call_id":"1","content":"doc: BADWORD"}]}))
        .await;
    assert_eq!(resp.status(), 403);
    let evs = s
        .events_where(|e| e.kind == EventKind::InboundBlocked)
        .await;
    assert_eq!(evs[1].findings[0].stage, Stage::ToolResult);
}

#[tokio::test]
async fn alert_score_passes_with_event() {
    let s = start(no_tweak, |r| r.with_detector(Arc::new(DummyDetector))).await;
    let resp = s.chat(chat_body("SUSPICIOUS text", false)).await;
    assert_eq!(resp.status(), 200);
    let evs = s.events_where(|e| e.kind == EventKind::InboundAlert).await;
    assert_eq!(evs.len(), 1);
}

#[tokio::test]
async fn blocklist_checked_first() {
    let bl = Arc::new(TestBlockList::default());
    *bl.blocked_ip.lock().unwrap() = Some("127.0.0.1".parse().unwrap());
    let s = start(no_tweak, {
        let bl = bl.clone();
        |r| r.with_blocklist(bl)
    })
    .await;
    let resp = s.chat(chat_body("hi", false)).await;
    assert_eq!(resp.status(), 403);
    // even unauthenticated / probe requests are refused before anything else
    let resp = s
        .client
        .post(format!("{}/api/pull", s.url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    assert_eq!(s.mock.hits(), 0);
}

#[tokio::test]
async fn stream_blocked_mid_stream() {
    let s = start(no_tweak, |r| {
        r.with_response_inspector(Arc::new(NeedleFactory {
            needle: "SECRET",
            redact: None,
        }))
    })
    .await;
    s.mock
        .set_pieces(&["Here is ", "some text and the SEC", "RET is 42", " more"]);
    let resp = s.chat(chat_body("hi", true)).await;
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();
    let (chunks, done) = parse_sse(&text);
    assert!(done, "stream terminated with [DONE]");
    let emitted = delta_text(&chunks);
    assert!(
        emitted.starts_with("Here is "),
        "earlier text delivered: {emitted:?}"
    );
    assert!(
        !text.contains("SECRET") && !text.contains("RET is 42"),
        "leak blocked: {text}"
    );
    let last = chunks.last().unwrap();
    assert_eq!(last["choices"][0]["finish_reason"], "content_filter");
    // Shield-owned, stable response id (RSP-2), never the upstream one.
    assert!(last["id"].as_str().unwrap().starts_with("chatcmpl-"));
    assert_eq!(last["id"], chunks[0]["id"]);

    let evs = s
        .events_where(|e| e.kind == EventKind::ResponseBlocked)
        .await;
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].stage, Stage::ResponseChunk);
    assert_eq!(evs[0].findings[0].rule_id, "needle_leak");
    assert_eq!(evs[0].severity, shield_core::Severity::Critical);
}

#[tokio::test]
async fn non_stream_response_block_and_redact() {
    let s = start(no_tweak, |r| {
        r.with_response_inspector(Arc::new(NeedleFactory {
            needle: "SECRET",
            redact: Some("010-1234"),
        }))
    })
    .await;
    s.mock.set_pieces(&["call 010-1234 please"]);
    let v: Value = s.chat(chat_body("hi", false)).await.json().await.unwrap();
    assert_eq!(
        v["choices"][0]["message"]["content"],
        "call [REDACTED] please"
    );
    let evs = s
        .events_where(|e| e.kind == EventKind::ResponseRedacted)
        .await;
    assert_eq!(evs.len(), 1);

    s.mock.set_pieces(&["the SECRET is 42"]);
    let v: Value = s.chat(chat_body("hi", false)).await.json().await.unwrap();
    assert_eq!(v["choices"][0]["finish_reason"], "content_filter");
    assert_eq!(
        v["choices"][0]["message"]["content"],
        shield_proxy::RESPONSE_BLOCKED_MESSAGE
    );
    let evs = s
        .events_where(|e| e.kind == EventKind::ResponseBlocked)
        .await;
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].stage, Stage::ResponseFinal);
}

#[tokio::test]
async fn completions_and_embeddings() {
    let s = start(no_tweak, |r| r.with_detector(Arc::new(DummyDetector))).await;
    let v: Value = s
        .post("/v1/completions")
        .json(&json!({"model":"m","prompt":"say hi"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["choices"][0]["text"], "Hello, world!");
    let resp = s
        .post("/v1/completions")
        .json(&json!({"model":"m","prompt":["ok","BADWORD"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    let resp = s
        .post("/v1/embeddings")
        .json(&json!({"model":"e","input":"hello"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn shadow_mode_never_blocks() {
    let s = start(
        |y| y.replace("mode: enforce", "mode: shadow"),
        |r| {
            r.with_detector(Arc::new(DummyDetector))
                .with_response_inspector(Arc::new(NeedleFactory {
                    needle: "SECRET",
                    redact: None,
                }))
        },
    )
    .await;
    let resp = s.chat(chat_body("BADWORD", false)).await;
    assert_eq!(resp.status(), 200, "shadow mode forwards");
    let evs = s
        .events_where(|e| e.kind == EventKind::InboundBlocked)
        .await;
    assert_eq!(evs.len(), 1);
    assert!(evs[0].shadow);

    s.mock.set_pieces(&["the SEC", "RET is 42"]);
    let text = s.chat(chat_body("hi", true)).await.text().await.unwrap();
    let (chunks, done) = parse_sse(&text);
    assert!(done);
    assert_eq!(
        delta_text(&chunks),
        "the SECRET is 42",
        "shadow mode passes text unchanged"
    );
    let evs = s
        .events_where(|e| e.kind == EventKind::ResponseBlocked)
        .await;
    assert_eq!(evs.len(), 1);
    assert!(evs[0].shadow);

    // protocol checks are still enforced in shadow mode
    let mut body = chat_body("hi", false);
    body["temperature"] = json!("hot");
    assert_eq!(s.chat(body).await.status(), 400);
}

#[tokio::test]
async fn fail_closed_on_detector_error() {
    let s = start(no_tweak, |r| {
        r.with_detector(Arc::new(BrokenDetector { hang: false }))
    })
    .await;
    let resp = s.chat(chat_body("hi", false)).await;
    // Fail-closed: not forwarded, but "could not inspect" is a retryable
    // 503, not a 403 policy block.
    assert_eq!(resp.status(), 503);
    assert!(resp.headers().contains_key("retry-after"));
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["error"]["code"], "inspection_unavailable");
    let evs = s
        .events_where(|e| e.kind == EventKind::SystemDegraded)
        .await;
    assert_eq!(evs.len(), 1);
    assert_eq!(s.mock.hits(), 0);
}

#[tokio::test]
async fn fail_open_on_detector_timeout() {
    let s = start(
        |y| y.replace("failure_policy: closed", "failure_policy: open"),
        |r| r.with_detector(Arc::new(BrokenDetector { hang: true })),
    )
    .await;
    let resp = s.chat(chat_body("hi", false)).await;
    assert_eq!(resp.status(), 200);
    let evs = s
        .events_where(|e| e.kind == EventKind::SystemDegraded)
        .await;
    assert_eq!(evs.len(), 1);
    assert!(evs[0].findings[0].evidence.contains("timed out"));
}

#[tokio::test]
async fn xff_ignored_from_untrusted_peer() {
    let s = start(no_tweak, |r| r.with_detector(Arc::new(DummyDetector))).await;
    let resp = s
        .post("/v1/chat/completions")
        .header("x-forwarded-for", "6.6.6.6")
        .json(&chat_body("BADWORD", false))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    let evs = s
        .events_where(|e| e.kind == EventKind::InboundBlocked)
        .await;
    assert_eq!(evs[0].source.client_ip.to_string(), "127.0.0.1");
    assert_eq!(evs[0].source.forwarded_chain, vec!["6.6.6.6"]);
}

#[tokio::test]
async fn xff_honoured_from_trusted_proxy() {
    let s = start(
        |y| {
            y.replace("auth:\n", "auth:\n  signed_user_secret: \"user-secret\"\n")
                + "auto_block:\n  trusted_proxies: [\"127.0.0.1/32\"]\n"
        },
        |r| r.with_detector(Arc::new(DummyDetector)),
    )
    .await;
    // The user header needs a signature bound to the API key (ING-2).
    let sig = shield_proxy::auth::sign_user(
        b"user-secret",
        shield_core::datetime::UtcDateTime::now().unix_timestamp(),
        Some("test-key"),
        "kim",
    );
    s.post("/v1/chat/completions")
        .header("x-forwarded-for", "6.6.6.6, 7.7.7.7")
        .header("x-shield-user", "kim")
        .header("x-shield-user-signature", sig)
        .json(&chat_body("BADWORD", false))
        .send()
        .await
        .unwrap();
    let evs = s
        .events_where(|e| e.kind == EventKind::InboundBlocked)
        .await;
    assert_eq!(evs[0].source.client_ip.to_string(), "7.7.7.7");
    assert_eq!(evs[0].source.user_id.as_deref(), Some("kim"));
}

/// Blocks only unauthenticated traffic from an IP, like an auto-block
/// "anon from this IP" entry earned by probes from a shared NAT address.
#[derive(Default)]
struct AnonOnlyBlockList;

#[async_trait::async_trait]
impl shield_core::BlockList for AnonOnlyBlockList {
    async fn is_blocked(&self, source: &shield_core::Source) -> Option<shield_core::BlockInfo> {
        (source.key_id.is_none() && source.user_id.is_none()).then_some(shield_core::BlockInfo {
            target: shield_core::Principal::Ip(source.client_ip),
            level: 1,
            until: None,
            strike_count: 3,
        })
    }
    async fn record_violation(
        &self,
        _v: &shield_core::Violation,
    ) -> Option<shield_core::BlockInfo> {
        None
    }
    async fn record_auth_failure(
        &self,
        _source: &shield_core::Source,
    ) -> Option<shield_core::BlockInfo> {
        None
    }
}

#[tokio::test]
async fn anon_ip_block_does_not_lock_out_valid_key() {
    let s = start(no_tweak, |r| r.with_blocklist(Arc::new(AnonOnlyBlockList))).await;
    // valid key on the same IP still works
    let resp = s.chat(chat_body("hi", false)).await;
    assert_eq!(resp.status(), 200);
    // unauthenticated request from that IP is refused before anything else
    let resp = s
        .client
        .post(format!("{}/v1/chat/completions", s.url))
        .json(&chat_body("hi", false))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    // a bogus token does not get past auth either
    let resp = s
        .client
        .post(format!("{}/v1/chat/completions", s.url))
        .bearer_auth("not-a-real-key")
        .json(&chat_body("hi", false))
        .send()
        .await
        .unwrap();
    assert!(matches!(resp.status().as_u16(), 401 | 403));
    assert_eq!(s.mock.hits(), 1);
}
