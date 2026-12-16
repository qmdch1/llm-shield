//! Tags longer than the text held for them: every attribute that loads a URL
//! is judged, and long attributes that load nothing pass.

use super::forms::{alerts, blocks, dlp, feed, passes, verdict, verdict_for, DATA, PLAIN};
use super::{
    HOLD, RULE_CSS_URL as CSS, RULE_HTML_AUTOLOAD as AUTOLOAD, RULE_HTML_LINK as LINK,
    RULE_OVERSIZED as OVERSIZED,
};
use crate::sanitize;

/// Around the bounds, and far past them.
const LENGTHS: [usize; 11] = [
    100, 1900, 2000, 2100, 4400, 4500, 4600, 4700, 5000, 9000, 20_000,
];

#[test]
fn the_url_of_a_long_tag() {
    for n in LENGTHS {
        let pad = "x".repeat(n);
        for text in [
            format!("<img alt=\"{pad}\" src=\"{DATA}\">"),
            format!("<img src=\"{DATA}\" alt=\"{pad}\">"),
            format!("Here is the chart.\n\n<img src=\"{DATA}\" alt=\"{pad}\">\n\nDone."),
            format!("<img data-x='{pad}'\nSRC = {DATA} >"),
            format!("<iframe title='{pad}' src='{DATA}'></iframe>"),
            format!("<img alt=\"a > b {pad}\" src=\"{DATA}\">"),
            format!("> <img alt=\"{pad}\n> more\"\n> src=\"{DATA}\">"),
        ] {
            blocks(&text, AUTOLOAD);
        }
        alerts(&format!("<a title=\"{pad}\" href=\"{DATA}\">x</a>"), LINK);
        alerts(&format!("<a href=\"{DATA}\" title=\"{pad}\">x</a>"), LINK);
        alerts(&format!("<img alt=\"{pad}\" src=\"{PLAIN}\">"), AUTOLOAD);
        passes(&format!("<img alt=\"{pad}\" src=\"images/a.png\">"));
        passes(&format!("<a title=\"{pad}\" href=\"{PLAIN}\">x</a>"));
    }
}

#[test]
fn other_attributes_of_a_long_tag() {
    let pad = "x".repeat(9000);
    let encoded = DATA.replace(':', "&colon;");
    for attr in [
        format!("srcset=\"a.png 1x, {DATA} 2x\""),
        format!("srcset=\"{DATA}\""),
        format!("poster={DATA}"),
        format!("src=\"{encoded}\""),
        format!("src=\"ht\ntps://{}\"", &DATA[8..]),
        format!("style=\"background:url&#40;{DATA})\""),
        format!("style=\"background:url(&quot;{DATA}&quot;)\""),
        format!("style=\"background:\\75rl({DATA})\""),
        format!("style=\"background:&#92;000075 rl({DATA})\""),
        format!("srcdoc=\"&lt;img src=&quot;{DATA}&quot;&gt;\""),
    ] {
        for text in [
            format!("<img title='{pad}' {attr}>"),
            format!("<img {attr} title='{pad}'>"),
            format!("<img title='{pad}' {attr} title='{pad}'>"),
        ] {
            let v = verdict(&dlp("{}"), &text);
            assert!(v.blocked, "{attr}");
        }
    }
    blocks(
        &format!("<img alt='{pad}' style=\"background:url({DATA})\">"),
        CSS,
    );
    blocks(
        &format!("<meta name='{pad}' http-equiv=refresh content=\"0; url={DATA}\">"),
        AUTOLOAD,
    );
    blocks(
        &format!("<meta content=\"0;URL='{DATA}'\" http-equiv=refresh name='{pad}'>"),
        AUTOLOAD,
    );
    alerts(&format!("<a ping=\"{DATA}\" title='{pad}'>x</a>"), LINK);
    for attr in [
        "srcset=\"a.png 1x, b.png 2x\"",
        "style=\"background:url&#40;a.png)\"",
        "srcdoc=\"&lt;img src=a.png&gt;\"",
        "data-src=\"URL\"",
        "title=\"src = URL\"",
        "src",
    ] {
        passes(&format!("<img alt='{pad}' {}>", attr.replace("URL", DATA)));
    }
}

/// Long attributes that load nothing.
#[test]
fn harmless_long_tags() {
    let base64 = "iVBORw0KGgoAAAANSUhEUgAAB4AAAAQ4url+/".repeat(8000);
    let path = "M10 10 h 80 v 80 h -80 Z ".repeat(800);
    let words = "A chart of the weather, with \u{ac00} and more. ".repeat(300);
    let css = "color: red; border: 1px solid; ".repeat(400);
    let set = "images/a.png 100w, images/b.png 200w, ".repeat(300);
    for text in [
        format!("<img src=\"data:image/png;base64,{base64}\">"),
        format!("<img alt='x' src='data:image/png;base64,{base64}' width=3>"),
        format!("<img src=data:image/png;base64,{base64}>"),
        format!("<img src=\"data&colon;image/png;base64,{base64}\">"),
        format!("<img srcset=\"data:image/png;base64,{base64} 1x, a.png 2x\">"),
        format!("<a href=\"data:application/pdf;base64,{base64}\">x</a>"),
        format!("<svg><path d=\"{path}\"/></svg>"),
        format!("<img alt=\"{words}\" src=\"a.png\">"),
        format!("<a title='{words}' href=\"docs/a.md\">x</a>"),
        format!("<p style=\"{css}\">x</p>"),
        format!(
            "<div style=\"background:url(&quot;data:image/png;base64,{base64}&quot;)\">x</div>"
        ),
        format!("<img srcset=\"{set}\">"),
        format!("<img src=\"images/{words}\">"),
        format!("<b {words}>x</b>"),
        format!("<meta name=description content=\"{words}\">"),
    ] {
        for chunk in [0, 7, 64, 257] {
            for f in [dlp("{}"), dlp("{ sanitize: redact }")] {
                let v = feed(&f, &text, chunk);
                let head: String = text.chars().take(60).collect();
                assert!(!v.blocked && v.findings.is_empty(), "{head}: {v:?}");
                assert!(v.text == text, "{head}");
            }
        }
    }
}

/// A URL that is itself longer than what is held.
#[test]
fn overlong_urls_in_tags() {
    let long = "A".repeat(HOLD + 100);
    for text in [
        format!("<img src=\"{DATA}{long}\">"),
        format!("<img src={DATA}{long}>"),
        format!("<a href='{DATA}{long}'>x</a>"),
        format!("<img srcset=\"a.png 1x, {DATA}{long} 2x\">"),
        format!("<img srcdoc=\"{long}\">"),
        format!("<img style=\"background:url&#40;{DATA}{long})\">"),
        format!("<meta content=\"0;url={DATA}{long}\">"),
        format!("<{DATA}{long}>"),
    ] {
        blocks(&text, OVERSIZED);
        blocks(&format!("Some words. {text} and more."), OVERSIZED);
    }
    passes(&format!("<img src=\"images/{long}\">"));
}

/// The text that is sent does not load the URL, also when the start of the
/// tag was sent before.
#[test]
fn removed_attributes_of_a_long_tag() {
    let all =
        "{ markdown_exfil: { action: redact, links: redact, autoload_without_data: redact } }";
    let f = dlp(all);
    let pad = "x".repeat(9000);
    let long = "A".repeat(HOLD);
    for (attr, left) in [
        (format!("src=\"{DATA}\""), String::new()),
        (format!("src={PLAIN}"), String::new()),
        (
            format!("srcset=\"a.png 1x, {DATA} 2x\""),
            "srcset=\"a.png 1x,  2x\"".into(),
        ),
        (
            format!("style=\"background:url&#40;{DATA})\""),
            "style=\"background:)\"".into(),
        ),
        (
            format!("src=\"{DATA}{long}\""),
            format!("data-removed=\"{DATA}{long}\""),
        ),
    ] {
        for (a, b) in [
            (format!("a <img alt=\"{pad}\" "), "> b".to_string()),
            ("a <img ".to_string(), format!(" alt=\"{pad}\"> b")),
        ] {
            let v = verdict(&f, &format!("{a}{attr}{b}"));
            assert_eq!(v.text, format!("{a}{left}{b}"));
            assert_eq!(v.findings.len(), 1);
        }
    }
    let v = verdict(&f, &format!("<a title='{pad}' href=\"{DATA}\">x</a>"));
    assert_eq!(v.text, format!("<a title='{pad}' >x</a>"));
}

#[test]
fn scripts_in_a_long_tag() {
    let f = dlp("{ sanitize: redact }");
    for n in LENGTHS {
        let pad = "x".repeat(n);
        for (attr, left) in [
            ("onclick=\"run(1)\"", ""),
            ("onload=run(1)", ""),
            ("href=\"javascript:run(1)\"", "href=\"#\""),
            ("href='java&Tab;script:run(1)'", "href=\"#\""),
            ("href=docs/a.md", "href=docs/a.md"),
            ("once", "once"),
        ] {
            for (a, b) in [
                (format!("a <a title=\"{pad}\" "), ">x</a> b".to_string()),
                ("a <a ".to_string(), format!(" title=\"{pad}\">x</a> b")),
            ] {
                let v = verdict_for(&f, &format!("{a}{attr}{b}"), &[sanitize::DETECTOR]);
                assert_eq!(v.text, format!("{a}{left}{b}"));
                assert_eq!(v.findings.len(), usize::from(attr != left));
            }
        }
    }
    let code = "run(1);".repeat(1000);
    for (attr, name) in [("onclick", ""), ("href", "javascript:")] {
        let v = verdict_for(
            &f,
            &format!("<a {attr}=\"{name}{code}\">x</a>"),
            &[sanitize::DETECTOR],
        );
        assert_eq!(v.text, format!("<a data-removed=\"{name}{code}\">x</a>"));
    }
}

/// A tag that a stray quote keeps open for longer than it is.
#[test]
fn a_tag_with_a_stray_quote() {
    for text in [
        format!("<img alt=it's src=\"{DATA}\"> and more"),
        format!("<img alt=a\"b src={DATA}> and more"),
        format!("<img{}src=\"{DATA}\"> and more", " ".repeat(2100)),
    ] {
        blocks(&text, AUTOLOAD);
        blocks(&format!("{text} {}", "word ".repeat(2000)), AUTOLOAD);
    }
}

/// Comparisons in code and unclosed tags without a URL.
#[test]
fn text_that_only_looks_like_a_tag() {
    let words = "some words of a text, ".repeat(600);
    for text in [
        format!("if a <b or c: {words}"),
        format!("for (i = 0; i <n; i++) {{ {words} }}"),
        format!("x <y and src = \"a.png\" {words}"),
        format!("<img alt=\"{words}"),
        format!("a <b it's \"{words}"),
        format!("<img src=\"{DATA}"),
    ] {
        passes(&text);
    }
}
