//! `upstream.url_replaces_v1`: an OpenAI-compatible upstream whose base
//! URL already stands for `/v1` (a gateway endpoint with its own path
//! prefix) gets the client path without its `/v1`; by default the whole
//! client path is appended to `upstream.url`.
use crate::common;

use std::sync::{Arc, Mutex};

use axum::extract::Request;
use axum::http::Method;
use axum::response::IntoResponse;
use axum::{Json, Router};
use common::*;
use serde_json::json;
use tokio::net::TcpListener;

/// An upstream that records `METHOD path?query` and answers any POST with
/// a chat completion and any GET with a model list.
async fn recording_upstream() -> (std::net::SocketAddr, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    let app = Router::new().fallback(move |req: Request| {
        let s = s.clone();
        async move {
            let target = req
                .uri()
                .path_and_query()
                .map_or_else(String::new, |p| p.as_str().to_string());
            s.lock().unwrap().push(format!("{} {target}", req.method()));
            if req.method() == Method::POST {
                Json(
                    json!({"id":"chatcmpl-1","object":"chat.completion","created":1,"model":"m",
                    "choices":[{"index":0,"finish_reason":"stop",
                        "message":{"role":"assistant","content":"Hello!"}}],
                    "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}),
                )
                .into_response()
            } else {
                Json(json!({"object":"list","data":[{"id":"m","object":"model"}]})).into_response()
            }
        }
    });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (addr, seen)
}

/// `upstream.url` set to `base` on the recording upstream, plus `extra`
/// upstream lines.
fn upstream_at(base: String, extra: &'static str) -> impl FnOnce(String) -> String {
    move |y| {
        let line = y
            .lines()
            .find(|l| l.trim_start().starts_with("url: \"http://127.0.0.1:"))
            .expect("upstream url line")
            .to_string();
        let new = format!("  url: \"{base}\"\n{extra}");
        y.replace(&line, new.trim_end_matches('\n'))
    }
}

async fn chat_and_models(s: &Shield) {
    assert_eq!(s.chat(chat_body("hi", false)).await.status(), 200);
    let models = s
        .client
        .get(format!("{}/v1/models", s.url))
        .bearer_auth(CLIENT_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(models.status(), 200);
}

#[tokio::test]
async fn client_v1_replaced_by_the_upstream_base_path() {
    let (up, seen) = recording_upstream().await;
    let s = start(
        upstream_at(
            format!("http://{up}/v1/acct/gw/compat/"),
            "  url_replaces_v1: true\n",
        ),
        |r| r,
    )
    .await;
    chat_and_models(&s).await;
    assert_eq!(
        *seen.lock().unwrap(),
        [
            "POST /v1/acct/gw/compat/chat/completions",
            "GET /v1/acct/gw/compat/models"
        ]
    );
}

/// Default: the client path is appended to the upstream URL as before.
#[tokio::test]
async fn default_appends_the_whole_client_path() {
    let (up, seen) = recording_upstream().await;
    let s = start(upstream_at(format!("http://{up}/prefix"), ""), |r| r).await;
    chat_and_models(&s).await;
    assert_eq!(
        *seen.lock().unwrap(),
        ["POST /prefix/v1/chat/completions", "GET /prefix/v1/models"]
    );
}
