//! Time of the link check and the script check on text made of the
//! characters they look for.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::forms::{feed, DATA};
use super::{factory_with, Allowlist, ExfilActions};
use shield_config::DlpAction;
use shield_core::ResponseInspectorFactory;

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
        ("short tags", rep("<b>a</b> <a href=\"docs/a.md\">b</a>\n")),
        (
            "long tag, text",
            format!("<img alt=\"{}\" src=\"a.png\">", rep("some words, ")),
        ),
        (
            "long tag, image",
            format!("<img src=\"data:image/png;base64,{}\">", rep("url4/+&uA")),
        ),
        (
            "long tag, attributes",
            format!("<img {}>", rep("src=\"a.png\" ")),
        ),
        (
            "long tag, url(",
            format!("<img alt=\"{}\">", rep("url(a&#")),
        ),
        ("unclosed tags", rep("<a title=\"word ")),
        ("unclosed, no blanks", rep("<i/src=")),
        ("unclosed, quoted", rep("> <a title='x\n> \"y\" ")),
        ("quote markers", rep("\n> > > >")),
    ]
}

fn checks() -> [(&'static str, Box<dyn ResponseInspectorFactory>); 2] {
    let links = factory_with(
        Arc::new(Allowlist::default()),
        ExfilActions::all(DlpAction::Alert),
        64,
    );
    let scripts = crate::sanitize::factory(DlpAction::Alert, 64);
    [("links", Box::new(links)), ("scripts", Box::new(scripts))]
}

/// `cargo test --release -p shield-dlp exfil::cost -- --ignored --nocapture`
#[test]
#[ignore = "timing table"]
fn table() {
    for (check, f) in checks() {
        println!("{check}: ms, 256 KiB whole, streamed; 1 MiB whole, streamed");
        for (i, (name, _)) in texts(1024).iter().enumerate() {
            let mut row = format!("{name:>24}");
            for n in [256 << 10, 1 << 20] {
                let text = &texts(n)[i].1;
                for chunk in [0, 32] {
                    let t = Instant::now();
                    feed(&*f, text, chunk);
                    row += &format!(" {:>9.1}", t.elapsed().as_secs_f64() * 1e3);
                }
            }
            println!("{row}");
        }
    }
}

/// Generous (debug builds, loaded machines): guards against a scan that
/// reads the same text again for every bracket or tag.
#[test]
fn bracket_text_is_read_in_bounded_time() {
    for (check, f) in checks() {
        for (name, text) in texts(64 << 10) {
            for chunk in [0, 32] {
                let t = Instant::now();
                feed(&*f, &text, chunk);
                let took = t.elapsed();
                let limit = Duration::from_secs(20);
                assert!(took < limit, "{check}, {name}, {chunk}: {took:?}");
            }
        }
    }
}
