//! Streaming cost of the response scanners on hostile output: text the
//! scanners hold back (an unterminated `<script>`) is not searched again
//! from the start for every opening tag on every chunk, and HTML tags are
//! found in linear time however many `<` the text holds. The bounds are
//! generous (debug builds, loaded machines): the scans they guard against
//! took minutes.

use std::time::{Duration, Instant};

use shield_config::ResponseDlpConfig;
use shield_core::{InspectCtx, ResponseInspectorFactory, Source, Stage};
use shield_dlp::DlpFactory;

fn ctx() -> InspectCtx {
    InspectCtx::new(
        uuid::Uuid::nil(),
        Source::from_peer("127.0.0.1".parse().unwrap()),
        Stage::ResponseChunk,
        "/v1/chat/completions",
    )
}

/// Feeds `text` in 32-char chunks (the proxy's coalescing size); returns
/// the emitted text.
fn stream(f: &DlpFactory, text: &str) -> String {
    let mut insp = f.create(&ctx()).expect("inspector");
    let cs: Vec<char> = text.chars().collect();
    let mut out = String::new();
    for ch in cs.chunks(32) {
        let o = insp.feed(&ch.iter().collect::<String>());
        out.push_str(&o.emit_text);
        assert!(!o.block);
    }
    out.push_str(&insp.finish().emit_text);
    out
}

fn timed(f: &DlpFactory, text: &str, limit: Duration) -> String {
    let t = Instant::now();
    let out = stream(f, text);
    let took = t.elapsed();
    assert!(took < limit, "{} bytes took {took:?}", text.len());
    out
}

#[test]
fn hostile_markup_streams_in_bounded_time() {
    for action in ["alert", "redact"] {
        let cfg: ResponseDlpConfig =
            serde_yaml::from_str(&format!("pii: {{}}\nsanitize: {action}\n")).unwrap();
        let f = DlpFactory::new(&cfg).unwrap();
        for text in [
            "<script>a".repeat(8000),
            "<script ".repeat(8000),
            format!("{}</script{}", "<script>".repeat(4000), " x".repeat(8000)),
            "<a ".repeat(20_000),
            format!("{}>", "<a ".repeat(20_000)),
            "<a \"x\" ".repeat(8000),
        ] {
            let out = timed(&f, &text, Duration::from_secs(10));
            if action == "redact" {
                assert!(!out.to_ascii_lowercase().contains("<script>"), "{action}");
            }
        }
    }
}
