//! An HTTP/1.1 offer to switch to h2c (what the JDK HttpClient sends by
//! default on `http://` URLs) is ignored: the request is served as
//! HTTP/1.1 and the upgrade headers never reach the upstream. Other
//! upgrades are still refused (tests/it/transport.rs).
use crate::common;

use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// The headers the JDK HttpClient (`HttpClient.Version.HTTP_2`, the
/// default) adds to a request on an `http://` URL.
const JDK_H2C_OFFER: &str = "Connection: Upgrade, HTTP2-Settings\r\n\
     Upgrade: h2c\r\n\
     HTTP2-Settings: AAEAAEAAAAIAAAABAAMAAABkAAQBAAAAAAUAAEAA\r\n";

async fn read_until_close(c: &mut TcpStream, wait: Duration) -> String {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match tokio::time::timeout_at(deadline, c.read(&mut buf)).await {
            Err(_) | Ok(Ok(0)) | Ok(Err(_)) => return String::from_utf8_lossy(&out).into_owned(),
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
        }
    }
}

/// A chat completion with the JDK's offer gets a normal 200 answer (no
/// 101, no refusal, no event), the connection stays usable for the next
/// request, and `/healthz` answers too.
#[tokio::test]
async fn jdk_h2c_offer_is_served_as_http11() {
    let s = start(|y| y, |r| r).await;
    let addr = s.url.trim_start_matches("http://").to_string();
    let body = r#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#;
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: shield.example.com\r\n\
         Authorization: Bearer {CLIENT_KEY}\r\n{JDK_H2C_OFFER}\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}\
         GET /v1/models HTTP/1.1\r\nHost: shield.example.com\r\n\
         Authorization: Bearer {CLIENT_KEY}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut c = TcpStream::connect(&addr).await.unwrap();
    c.write_all(req.as_bytes()).await.unwrap();
    let reply = read_until_close(&mut c, Duration::from_secs(5)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(!reply.contains(" 101 "), "{reply}");
    assert!(
        !reply.to_ascii_lowercase().contains("\r\nupgrade:"),
        "{reply}"
    );
    assert!(reply.contains("Hello, world!"), "{reply}");
    assert_eq!(
        reply.matches("HTTP/1.1 200").count(),
        2,
        "both served: {reply}"
    );
    assert!(s
        .sink
        .events()
        .iter()
        .all(|e| e.findings.iter().all(|f| f.rule_id != "protocol_upgrade")));

    let mut c = TcpStream::connect(&addr).await.unwrap();
    c.write_all(
        format!("GET /healthz HTTP/1.1\r\nHost: x\r\n{JDK_H2C_OFFER}Connection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let reply = read_until_close(&mut c, Duration::from_secs(2)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(reply.ends_with("ok\n"), "{reply}");
}

/// The offer's headers are not forwarded to the upstream.
#[tokio::test]
async fn h2c_offer_headers_are_not_forwarded() {
    let s = start(|y| y, |r| r).await;
    let addr = s.url.trim_start_matches("http://").to_string();
    let body = r#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#;
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\n\
         Authorization: Bearer {CLIENT_KEY}\r\n{JDK_H2C_OFFER}\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut c = TcpStream::connect(&addr).await.unwrap();
    c.write_all(req.as_bytes()).await.unwrap();
    let reply = read_until_close(&mut c, Duration::from_secs(2)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert_eq!(s.mock.hits(), 1);
    let (_, headers, _) = s.mock.last();
    assert!(!headers.contains_key("upgrade"), "{headers:?}");
    assert!(!headers.contains_key("http2-settings"), "{headers:?}");
    for v in headers.get_all("connection") {
        let v = v.to_str().unwrap().to_ascii_lowercase();
        assert!(
            !v.contains("upgrade") && !v.contains("http2-settings"),
            "{headers:?}"
        );
    }
}
