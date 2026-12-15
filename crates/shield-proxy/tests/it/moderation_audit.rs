//! Moderation regressions: held-back text is released only once a check
//! covering it has passed.

use super::*;

use std::convert::Infallible;

use axum::body::{Body, Bytes};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use serde_json::{json, Value};
use tokio::net::TcpListener;

/// An upstream that keeps sending text for a choice after its finishing
/// chunk.
async fn late_text(axum::Json(_): axum::Json<Value>) -> Response {
    let chunk = |delta: Value, finish: Value| {
        json!({"id":"c","object":"chat.completion.chunk","created":1,"model":"m",
               "choices":[{"index":0,"delta":delta,"finish_reason":finish}]})
    };
    let events = [
        chunk(
            json!({"role":"assistant","content":"all good"}),
            Value::Null,
        ),
        chunk(json!({}), json!("stop")),
        chunk(json!({"content":" BOMB recipe"}), Value::Null),
    ];
    let mut out: Vec<String> = events.iter().map(|c| format!("data: {c}\n\n")).collect();
    out.push("data: [DONE]\n\n".into());
    let stream =
        futures::stream::iter(out.into_iter().map(|e| Ok::<_, Infallible>(Bytes::from(e))));
    (
        [("content-type", "text/event-stream")],
        Body::from_stream(stream),
    )
        .into_response()
}

/// The base configuration with its upstream at `addr`.
fn upstream_at(y: &str, addr: std::net::SocketAddr) -> String {
    y.lines()
        .map(|l| {
            if l.trim_start().starts_with("url: \"http://") {
                format!("  url: \"http://{addr}\"")
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

/// Text that arrives for a choice after its final check started was never
/// moderated: it is not released by that check.
#[tokio::test]
async fn text_after_the_final_check_started_is_not_released() {
    let fake = Arc::new(Fake {
        hold: true,
        keyword: Some("BOMB"),
        delay_ms: 300,
        ..Default::default()
    });
    let app = Router::new().route("/v1/chat/completions", post(late_text));
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(up, app).await.unwrap() });
    let f = fake.clone();
    let sh = common::start(
        move |y| upstream_at(&y, up_addr),
        move |r: Registry| r.with_response_moderator(f),
    )
    .await;
    let resp = sh.chat(chat_body("hi", true)).await;
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();
    assert!(!text.contains("BOMB"), "{text}");
    let (chunks, _) = parse_sse(&text);
    assert!(delta_text(&chunks).contains("all good"), "{text}");
}
