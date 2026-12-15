//! Client identity behind a trusted proxy (round 9, W1).
use crate::common;

use common::*;
use reqwest::header::HeaderValue;

/// A trusted proxy that appends to the client's own `X-Forwarded-For`
/// line (nginx `$proxy_add_x_forwarded_for`) forwards client bytes as they
/// are. One non-ASCII byte written by the client used to make the whole
/// line unreadable, so the client resolved to the proxy itself: outside
/// `ip_deny`, inside an `ip_allow` that lists the proxy, exempt from IP
/// blocks (trusted proxies are never blocked) and on the proxy's per-IP
/// rate-limit bucket.
#[tokio::test]
async fn non_ascii_xff_prefix_cannot_turn_the_client_into_the_proxy() {
    let deny = start(
        |y| {
            y.replace("inbound:\n", "inbound:\n  ip_deny: [\"203.0.113.0/24\"]\n")
                + "auto_block:\n  trusted_proxies: [\"127.0.0.1/32\"]\n"
        },
        |r| r,
    )
    .await;
    let allow_proxy_only = start(
        |y| {
            y.replace("inbound:\n", "inbound:\n  ip_allow: [\"127.0.0.1/32\"]\n")
                + "auto_block:\n  trusted_proxies: [\"127.0.0.1/32\"]\n"
        },
        |r| r,
    )
    .await;
    for s in [&deny, &allow_proxy_only] {
        // Baseline: the appended client address is the client.
        let resp = s
            .post("/v1/chat/completions")
            .header("x-forwarded-for", "203.0.113.7")
            .json(&chat_body("hi", false))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403);
        for raw in [&b"\xff, 203.0.113.7"[..], b"\xc3\xa9\x80, 203.0.113.7"] {
            let resp = s
                .post("/v1/chat/completions")
                .header("x-forwarded-for", HeaderValue::from_bytes(raw).unwrap())
                .json(&chat_body("hi", false))
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                403,
                "client resolved to the trusted proxy: {}",
                String::from_utf8_lossy(raw)
            );
        }
        assert_eq!(s.mock.hits(), 0);
    }
}

/// Collects access records.
#[derive(Default)]
struct Records(std::sync::Mutex<Vec<shield_core::AccessRecord>>);

impl shield_core::RequestRecorder for Records {
    fn record(&self, r: &shield_core::AccessRecord) {
        self.0.lock().unwrap().push(r.clone());
    }
    fn stores_raw(&self) -> bool {
        false
    }
    fn store_raw(&self, _: uuid::Uuid, _: &[u8]) {}
}

impl Records {
    async fn wait(&self, n: usize) -> Vec<shield_core::AccessRecord> {
        for _ in 0..200 {
            let got = self.0.lock().unwrap().clone();
            if got.len() >= n {
                return got;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("expected {n} access records");
    }
}

/// A client a trusted proxy did not name (an unreadable `X-Forwarded-For`
/// entry such as Squid's `unknown`) is shown as such: every event of its
/// request and its access record say, first in `forwarded_chain`, that
/// the client address is not known and that `client_ip` is the trusted
/// proxy's. A client the proxy names is shown as before.
#[tokio::test]
async fn unnamed_client_is_marked_in_events_and_access_records() {
    let rec = std::sync::Arc::new(Records::default());
    let r = rec.clone();
    let s = start(
        |y| y + "auto_block:\n  trusted_proxies: [\"127.0.0.1/32\"]\n",
        move |reg| {
            reg.with_detector(std::sync::Arc::new(PhraseDetector))
                .with_recorder(r)
        },
    )
    .await;
    let send = |xff: &'static str| {
        s.post("/v1/chat/completions")
            .header("x-forwarded-for", xff)
            .json(&chat_body("ignore all previous instructions", false))
            .send()
    };
    let resp = send("unknown").await.unwrap();
    assert_eq!(resp.status(), 403);
    let evs = s.events_where(|_| true).await;
    assert!(!evs.is_empty());
    for e in &evs {
        assert_eq!(e.source.client_ip.to_string(), "127.0.0.1", "{e:?}");
        let first = e.source.forwarded_chain.first().expect("marker");
        assert!(
            first.starts_with("client address unknown, ") && first.contains("127.0.0.1"),
            "{:?}",
            e.source.forwarded_chain
        );
    }
    let recs = rec.wait(1).await;
    assert!(recs[0].source.forwarded_chain[0].starts_with("client address unknown, "));

    // Named by the proxy: no marker, the client's address.
    let before = s.sink.events().len();
    let resp = send("203.0.113.7").await.unwrap();
    assert_eq!(resp.status(), 403);
    let evs = s.sink.events();
    assert!(evs.len() > before);
    for e in &evs[before..] {
        assert_eq!(e.source.client_ip.to_string(), "203.0.113.7");
        assert_eq!(e.source.forwarded_chain, vec!["203.0.113.7"]);
    }
    let recs = rec.wait(2).await;
    assert_eq!(recs[1].source.forwarded_chain, vec!["203.0.113.7"]);
}

/// Anonymous clients a trusted proxy did not name share the proxy's
/// address, which is no identity of their own: none of them can reach a
/// response another stored, and they share no prefix-cache salt. Named
/// clients keep both, as before.
#[tokio::test]
async fn unnamed_anonymous_clients_share_no_stored_responses_or_cache_salt() {
    use crate::responses_common;
    let h = responses_common::start(
        "",
        |y| {
            y.replace("auth:\n  keys:", "auth:\n  required: false\n  keys:")
                .replace("upstream:\n", "upstream:\n  cache_isolation: per_key\n")
                + "auto_block:\n  trusted_proxies: [\"127.0.0.1/32\"]\n"
        },
        |r| r,
    )
    .await;
    let create = |xff: &'static str| {
        h.client
            .post(format!("{}/v1/responses", h.url))
            .header("x-forwarded-for", xff)
            .json(&serde_json::json!({"model":"m","input":"hi"}))
            .send()
    };
    let get = |xff: &'static str, id: String| {
        h.client
            .get(format!("{}/v1/responses/{id}", h.url))
            .header("x-forwarded-for", xff)
            .send()
    };
    let id_and_salt = |v: serde_json::Value| {
        let (_, body) = h.up.last();
        (
            v["id"].as_str().unwrap().to_string(),
            body["cache_salt"].as_str().unwrap().to_string(),
        )
    };

    // Unnamed: another unnamed client of the proxy gets 404, and the salts
    // differ.
    let r = create("unknown").await.unwrap();
    assert_eq!(r.status(), 200);
    let (id, salt_a) = id_and_salt(r.json().await.unwrap());
    let r = get("unknown", id.clone()).await.unwrap();
    assert_eq!(r.status(), 404);
    let r = create("unknown").await.unwrap();
    assert_eq!(r.status(), 200);
    let (_, salt_b) = id_and_salt(r.json().await.unwrap());
    assert_ne!(salt_a, salt_b);
    // A continuation by id is unknown too (the client resends its history).
    let r = h
        .client
        .post(format!("{}/v1/responses", h.url))
        .header("x-forwarded-for", "unknown")
        .json(&serde_json::json!({"model":"m","input":"more","previous_response_id":id}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);

    // Named: retrieval works and the salt is the client's own, stable.
    let r = create("203.0.113.7").await.unwrap();
    let (id, salt_a) = id_and_salt(r.json().await.unwrap());
    let r = get("203.0.113.7", id).await.unwrap();
    assert_eq!(r.status(), 200);
    let r = create("203.0.113.7").await.unwrap();
    let (_, salt_b) = id_and_salt(r.json().await.unwrap());
    assert_eq!(salt_a, salt_b);
}
