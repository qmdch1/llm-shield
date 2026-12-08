//! Output repetition loop breaker (D63) over HTTP.

use crate::common;

use common::{chat_body, delta_text, parse_sse, start, Shield};
use shield_core::EventKind;
use shield_proxy::RESPONSE_BLOCKED_MESSAGE;

fn cut(y: String) -> String {
    format!("{y}stream:\n  loop_breaker:\n    action: block\n")
}

async fn stream(sh: &Shield) -> (String, Vec<serde_json::Value>, bool) {
    let resp = sh.chat(chat_body("hi", true)).await;
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();
    let (chunks, done) = parse_sse(&text);
    (text, chunks, done)
}

fn last_finish(chunks: &[serde_json::Value]) -> String {
    chunks
        .iter()
        .rev()
        .find_map(|c| c["choices"][0]["finish_reason"].as_str())
        .unwrap_or_default()
        .to_string()
}

fn looping_pieces() -> Vec<&'static str> {
    let mut p = vec!["Here is a poem: "];
    for _ in 0..100 {
        p.push("po");
        p.push("em ");
    }
    p
}

#[tokio::test]
async fn stream_loop_is_cut_with_content_filter() {
    let sh = start(cut, |r| r).await;
    sh.mock.set_pieces(&looping_pieces());
    let (text, chunks, done) = stream(&sh).await;
    assert!(done, "{text}");
    assert_eq!(last_finish(&chunks), "content_filter");
    let released = delta_text(&chunks);
    assert!(released.matches("poem").count() < 60, "{released}");
    let evs = sh
        .events_where(|e| e.kind == EventKind::ResponseBlocked)
        .await;
    assert_eq!(evs[0].findings[0].rule_id, "output_repetition_loop");
}

#[tokio::test]
async fn stream_loop_alert_by_default() {
    let sh = start(|y| y, |r| r).await;
    let pieces = looping_pieces();
    sh.mock.set_pieces(&pieces);
    let (text, chunks, done) = stream(&sh).await;
    assert!(done, "{text}");
    assert_eq!(last_finish(&chunks), "stop");
    assert_eq!(delta_text(&chunks), pieces.concat());
    let evs = sh
        .events_where(|e| e.kind == EventKind::ResponseAlert)
        .await;
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].findings.len(), 1);
}

#[tokio::test]
async fn stream_markdown_and_code_do_not_fire() {
    let sh = start(cut, |r| r).await;
    let mut doc = String::from("| id | name | score |\n|----|------|-------|\n");
    for i in 0..80 {
        doc.push_str(&format!("| {i} | user{i} | {} |\n", i * 3 % 17));
    }
    doc.push_str(&format!("\n{}\n\n```rust\n", "-".repeat(100)));
    for depth in 0..10 {
        doc.push_str(&format!("{}fn f{depth}() {{\n", "    ".repeat(depth)));
    }
    doc.push_str(&format!("// {}\n```\n", "=".repeat(78)));
    let pieces: Vec<String> = doc
        .chars()
        .collect::<Vec<_>>()
        .chunks(5)
        .map(|c| c.iter().collect())
        .collect();
    let refs: Vec<&str> = pieces.iter().map(String::as_str).collect();
    sh.mock.set_pieces(&refs);
    let (text, chunks, done) = stream(&sh).await;
    assert!(done, "{text}");
    assert_eq!(last_finish(&chunks), "stop");
    assert_eq!(delta_text(&chunks), doc);
    assert!(sh.sink.events().is_empty());
}

#[tokio::test]
async fn non_stream_loop_is_blocked() {
    let sh = start(cut, |r| r).await;
    sh.mock.set_pieces(&looping_pieces());
    let v: serde_json::Value = sh.chat(chat_body("hi", false)).await.json().await.unwrap();
    assert_eq!(v["choices"][0]["finish_reason"], "content_filter");
    assert_eq!(
        v["choices"][0]["message"]["content"],
        RESPONSE_BLOCKED_MESSAGE
    );
}
