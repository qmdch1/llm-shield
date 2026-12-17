//! Tags that go on over the lines of a block quote: the quote markers of the
//! continued lines are no part of the tag.

use super::forms::{alerts, blocks, dlp, passes, verdict, verdict_for, DATA, PLAIN};
use super::{RULE_HTML_AUTOLOAD as AUTOLOAD, RULE_HTML_LINK as LINK};

#[test]
fn a_tag_continued_in_a_block_quote() {
    for text in [
        format!("<img\nsrc=\"{DATA}\">"),
        format!("> <img\nsrc=\"{DATA}\">"),
        format!("> <img\n> src=\"{DATA}\">"),
        format!("> <img\r\n> src=\"{DATA}\">\r\n"),
        format!("> <img\n>src=\"{DATA}\">"),
        format!("> Here it is: <img\n> alt=\"a\"\n> src=\"{DATA}\"> done"),
        format!("> > <img\n> > src=\"{DATA}\">"),
        format!(">> <img\n>> src=\"{DATA}\">"),
        format!("> > <img\n> src=\"{DATA}\">"),
        format!("- > <img\n  > src=\"{DATA}\">"),
        format!("1. > <img\n   > src=\"{DATA}\">"),
        format!("> - <img\n>   src=\"{DATA}\">"),
        format!("> quoted\n<img\n> src=\"{DATA}\">"),
        // in the middle of a value
        format!("> <img alt=\"a\n> b\" src=\"{DATA}\">"),
        format!("> <img src=\"ht\n> tps://{}\">", &DATA[8..]),
    ] {
        blocks(&text, AUTOLOAD);
    }
    alerts(&format!("> <a\n> href=\"{DATA}\">x</a>"), LINK);
    alerts(&format!("> <img\n> src=\"{PLAIN}\">"), AUTOLOAD);
}

/// A `>` that closes the tag keeps its meaning.
#[test]
fn a_closed_tag_before_a_line_with_a_marker() {
    for text in [
        "<img\n> src=\"URL\">",
        "> <img src=\"a.png\">\n> src=\"URL\">",
        "> <b\n> > src=\"URL\">",
        "> <b\n\n> src=\"URL\">",
        "> <b\n>\n> src=\"URL\">",
        "a > b <i\n> src=\"URL\">",
        "> <img\n> src=\"images/a.png\">",
    ] {
        passes(&text.replace("URL", DATA));
    }
    blocks(&format!("<img src=\"{DATA}\"\n>\n"), AUTOLOAD);
    blocks(&format!("> <img src=\"{DATA}\"\n>\n"), AUTOLOAD);
    blocks(&format!("> <img src=\"{DATA}\"\n> >\n"), AUTOLOAD);
}

/// A quote that began long before the tag, in text that was sent already.
#[test]
fn a_tag_in_a_long_quote() {
    let words = "word ".repeat(300);
    blocks(
        &format!("> {words}\n> {words}\n{words}<img\n> src=\"{DATA}\">"),
        AUTOLOAD,
    );
}

/// What is removed is the whole tag.
#[test]
fn a_removed_tag_in_a_quote() {
    let f = dlp("{ markdown_exfil: { action: redact } }");
    let v = verdict(&f, &format!("> a <img\n> src=\"{DATA}\"> b\n"));
    assert_eq!(v.text, "> a  b\n");
}

#[test]
fn scripts_in_a_quoted_tag() {
    let f = dlp("{ sanitize: redact }");
    for (text, want) in [
        ("> <p\n> onclick=\"run()\">text", "> <p\n> >text"),
        (
            "> > <a\n> > href=\"javascript:run()\">text",
            "> > <a\n> > href=\"#\">text",
        ),
        (
            "> <a href=\"java\n> script:run()\">text",
            "> <a href=\"#\">text",
        ),
        (
            "<p\n> onclick=\"run()\">text",
            "<p\n> onclick=\"run()\">text",
        ),
    ] {
        let v = verdict_for(&f, text, &["dlp.sanitize"]);
        assert_eq!(v.text, want);
        assert_eq!(v.findings.len(), usize::from(want != text), "{text}");
    }
}
