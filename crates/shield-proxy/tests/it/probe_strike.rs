//! Probe strikes follow from what the client chose to do: on a plain-HTTP
//! listener without required authentication, a probe-path request shaped
//! like a browser's own (a web page can make a visitor's browser send it,
//! with no `Origin` or `Sec-Fetch-*` header over plain HTTP) raises the
//! `admin_endpoint_probe` event, marked, and earns no strike. Everything
//! else keeps the strike.

use crate::common;

use std::sync::Arc;

use common::*;
use shield_core::Category;

const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
    (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const FIREFOX: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0";

fn auth_off(y: String) -> String {
    y.replace("auth:\n  keys:", "auth:\n  required: false\n  keys:")
}

async fn shield(tweak: fn(String) -> String) -> (Shield, Arc<TestBlockList>) {
    let bl = Arc::new(TestBlockList::default());
    let b = bl.clone();
    (start(tweak, move |r| r.with_blocklist(b)).await, bl)
}

fn browser(s: &Shield, path: &str, ua: &str, accept: &str) -> reqwest::RequestBuilder {
    s.client
        .get(format!("{}{path}", s.url))
        .header("user-agent", ua)
        .header("accept", accept)
        .header("accept-language", "en-US,en;q=0.9")
}

fn strikes(bl: &TestBlockList) -> usize {
    bl.violations.lock().unwrap().len()
}

#[tokio::test]
async fn browser_shaped_probe_on_plain_http_without_auth_earns_no_strike() {
    let (s, bl) = shield(auth_off).await;
    let requests = [
        // A navigation (link, iframe, window.open).
        browser(
            &s,
            "/.env",
            CHROME,
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        ),
        // <img src>.
        browser(
            &s,
            "/wp-admin/",
            FIREFOX,
            "image/avif,image/webp,image/png,image/svg+xml,image/*;q=0.8,*/*;q=0.5",
        ),
        // <script src> / fetch().
        browser(&s, "/api/pull", CHROME, "*/*"),
    ];
    for r in requests {
        let resp = r.send().await.unwrap();
        assert_eq!(resp.status(), 404);
    }
    assert_eq!(strikes(&bl), 0);
    let evs = s
        .events_where(|e| {
            e.findings
                .iter()
                .any(|f| f.category == Category::AdminEndpointProbe)
        })
        .await;
    assert!(!evs.is_empty());
    assert!(
        evs[0].reason_text.as_deref().unwrap().contains("no strike"),
        "{:?}",
        evs[0].reason_text
    );
    assert!(evs[0].findings[0].evidence.contains("browser-shaped"));
    assert!(evs[0].block.is_none());

    // The same paths from a tool, or with credentials: a strike each.
    let resp = s
        .client
        .get(format!("{}/.env", s.url))
        .header("user-agent", "curl/8.5.0")
        .header("accept", "*/*")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
    assert_eq!(strikes(&bl), 1);
    let resp = browser(&s, "/.env", CHROME, "*/*")
        .bearer_auth(CLIENT_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
    assert_eq!(strikes(&bl), 2);
    // A browser User-Agent without the rest of a browser's headers.
    let resp = s
        .client
        .get(format!("{}/.env", s.url))
        .header("user-agent", CHROME)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
    assert_eq!(strikes(&bl), 3);
}

/// With required authentication the strike stays, whatever the shape.
#[tokio::test]
async fn probe_with_required_auth_keeps_the_strike() {
    let (s, bl) = shield(|y| y).await;
    let resp = browser(&s, "/.env", CHROME, "text/html,*/*;q=0.8")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
    assert_eq!(strikes(&bl), 1);
}

/// An API client with a browser-like User-Agent (an Electron editor) is
/// served as before.
#[tokio::test]
async fn api_client_with_a_browser_user_agent_is_unaffected() {
    let (s, bl) = shield(auth_off).await;
    let resp = s
        .post("/v1/chat/completions")
        .header(
            "user-agent",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
             (KHTML, like Gecko) Cursor/0.44.0 Chrome/128.0.0.0 Electron/32.2.6 Safari/537.36",
        )
        .header("accept", "*/*")
        .header("accept-language", "en")
        .json(&chat_body("hello", false))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(strikes(&bl), 0);
}
