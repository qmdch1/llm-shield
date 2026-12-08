//! ING-5: streaming quota settlement cannot be dodged by the client.

use crate::common;

use std::convert::Infallible;
use std::sync::{Arc, Mutex};

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use common::{base_yaml, parse_sse, CLIENT_KEY};
use serde_json::{json, Value};
use shield_config::Config;
use shield_core::Registry;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[derive(Default)]
struct Up {
    /// Honour `stream_options.include_usage` (like vLLM / OpenAI).
    send_usage: bool,
    usage_total: u64,
    reasoning_len: usize,
    requests: Mutex<Vec<Value>>,
}

async fn chat(State(up): State<Arc<Up>>, Json(body): Json<Value>) -> Response {
    up.requests.lock().unwrap().push(body.clone());
    let chunk = |delta: Value, finish: Value| {
        json!({"id":"x","object":"chat.completion.chunk","created":1,"model":"m",
               "choices":[{"index":0,"delta":delta,"finish_reason":finish}]})
    };
    let mut events = vec![
        chunk(json!({"role":"assistant"}), Value::Null),
        // `reasoning` was not counted by the old meter.
        chunk(
            json!({"reasoning": "r".repeat(up.reasoning_len)}),
            Value::Null,
        ),
        chunk(json!({"content": "ok"}), json!("stop")),
    ];
    if up.send_usage && body["stream_options"]["include_usage"] == json!(true) {
        events.push(
            json!({"id":"x","object":"chat.completion.chunk","created":1,"model":"m",
            "choices":[],"usage":{"prompt_tokens":1,"completion_tokens":up.usage_total - 1,
            "total_tokens":up.usage_total}}),
        );
    }
    let mut out: Vec<String> = events.iter().map(|e| format!("data: {e}\n\n")).collect();
    out.push("data: [DONE]\n\n".into());
    let stream =
        futures::stream::iter(out.into_iter().map(|e| Ok::<_, Infallible>(Bytes::from(e))));
    (
        [("content-type", "text/event-stream")],
        Body::from_stream(stream),
    )
        .into_response()
}

struct H {
    url: String,
    up: Arc<Up>,
    client: reqwest::Client,
    _tx: oneshot::Sender<()>,
}

async fn start(up: Up, daily: u64) -> H {
    let up = Arc::new(up);
    let app = Router::new()
        .route("/v1/chat/completions", post(chat))
        .with_state(up.clone());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let yaml = base_yaml(up_addr).replace(
        "inbound:\n",
        &format!("inbound:\n  quota: {{ per_key_daily_tokens: {daily} }}\n"),
    );
    let config = Arc::new(Config::from_yaml_str_with(&yaml, |_| None).expect("config"));
    let state = shield_proxy::AppState::new(config, Registry::new()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        shield_proxy::serve(listener, state, None, async {
            let _ = rx.await;
        })
        .await
        .unwrap();
    });
    H {
        url: format!("http://{addr}"),
        up,
        client: shield_proxy::tls::http_client_builder()
            .no_proxy()
            .build()
            .unwrap(),
        _tx: tx,
    }
}

impl H {
    async fn stream(&self, extra: Value) -> (u16, Vec<Value>) {
        let mut body = json!({"model":"m","messages":[{"role":"user","content":"hi"}],
                              "stream":true,"max_tokens":100});
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        let resp = self
            .client
            .post(format!("{}/v1/chat/completions", self.url))
            .bearer_auth(CLIENT_KEY)
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap();
        // Let the stream state (and its meter) drop.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        if status != 200 {
            return (status, Vec::new());
        }
        (status, parse_sse(&text).0)
    }
}

#[tokio::test]
async fn usage_is_forced_upstream_and_stripped_for_the_client() {
    let h = start(
        Up {
            send_usage: true,
            usage_total: 4950,
            reasoning_len: 2000,
            ..Default::default()
        },
        5000,
    )
    .await;
    let (status, chunks) = h.stream(json!({})).await;
    assert_eq!(status, 200);
    let req = h.up.requests.lock().unwrap().last().cloned().unwrap();
    assert_eq!(req["stream_options"]["include_usage"], json!(true));
    assert!(
        chunks.iter().all(|c| c.get("usage").is_none()),
        "usage chunk leaked to a client that did not ask: {chunks:?}"
    );
    // The upstream usage (4950) was charged: 4950 + 101 > 5000.
    let (status, _) = h.stream(json!({})).await;
    assert_eq!(status, 429, "quota not charged from upstream usage");
}

#[tokio::test]
async fn usage_forwarded_when_client_asked() {
    let h = start(
        Up {
            send_usage: true,
            usage_total: 10,
            ..Default::default()
        },
        100_000,
    )
    .await;
    let (status, chunks) = h
        .stream(json!({"stream_options":{"include_usage":true}}))
        .await;
    assert_eq!(status, 200);
    assert!(chunks
        .iter()
        .any(|c| c["usage"]["total_tokens"] == json!(10)));
}

#[tokio::test]
async fn missing_usage_charges_full_reservation() {
    // Reservation = 1 input + 100 output tokens. Without upstream usage the
    // full 101 is charged: two requests fit in 250, the third does not.
    let h = start(
        Up {
            reasoning_len: 20,
            ..Default::default()
        },
        250,
    )
    .await;
    assert_eq!(h.stream(json!({})).await.0, 200);
    assert_eq!(h.stream(json!({})).await.0, 200);
    assert_eq!(h.stream(json!({})).await.0, 429);
}
