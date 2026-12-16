//! Time of the link check on text made of the characters it looks for.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::forms::{feed, DATA};
use super::{factory_with, Allowlist, ExfilActions};
use shield_config::DlpAction;

fn texts(n: usize) -> Vec<(&'static str, String)> {
    let rep = |s: &str| s.repeat(n / s.len());
    vec![
        (
            "prose",
            rep("Some words of a sentence, and [a link](docs/a.md).\n"),
        ),
        ("](", rep("](")),
        ("[x](", rep("[x](")),
        ("](url", rep("](https://e.example/")),
        ("](url unclosed title", rep("[x](https://e.example/ \"t ")),
        ("] + 250 spaces", rep(&format!("]{}", " ".repeat(250)))),
        ("] + 3000 spaces", rep(&format!("[x]{}(", " ".repeat(3000)))),
        (
            "](url + 2000 spaces",
            rep(&format!("](h://a{}", " ".repeat(2000))),
        ),
        (
            "](a + shared spaces",
            rep(&format!("{}{}", "](ab:".repeat(400), " ".repeat(800))),
        ),
        ("(((", rep("(")),
        ("](h:(((", rep(&format!("](h:{}", "(".repeat(2000)))),
        (
            "nested closed",
            rep(&format!("{}{}", "](h://a/".repeat(200), ")".repeat(200))),
        ),
        ("backslashes", rep("\\")),
        ("links with data", rep(&format!("[x]({DATA}) "))),
        ("<a", rep("<a ")),
    ]
}

fn exfil() -> impl shield_core::ResponseInspectorFactory {
    factory_with(
        Arc::new(Allowlist::default()),
        ExfilActions::all(DlpAction::Alert),
        64,
    )
}

/// `cargo test --release -p shield-dlp exfil::cost -- --ignored --nocapture`
#[test]
#[ignore = "timing table"]
fn table() {
    let f = exfil();
    for (i, (name, _)) in texts(1024).iter().enumerate() {
        let mut row = format!("{name:>24}");
        for n in [256 << 10, 1 << 20] {
            let text = &texts(n)[i].1;
            for chunk in [0, 32] {
                let t = Instant::now();
                feed(&f, text, chunk);
                row += &format!(" {:>9.1}", t.elapsed().as_secs_f64() * 1e3);
            }
        }
        println!("{row}  ms (256 KiB whole, streamed; 1 MiB whole, streamed)");
    }
}

/// Generous (debug builds, loaded machines): guards against a scan that
/// reads the same text again for every bracket.
#[test]
fn bracket_text_is_read_in_bounded_time() {
    let f = exfil();
    for (name, text) in texts(64 << 10) {
        for chunk in [0, 32] {
            let t = Instant::now();
            feed(&f, &text, chunk);
            let took = t.elapsed();
            assert!(took < Duration::from_secs(20), "{name}, {chunk}: {took:?}");
        }
    }
}
