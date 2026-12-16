//! Hidden text in presentations by colour: the colour of a run and of
//! what is drawn under it come from the theme, carry transforms or belong
//! to a table. Each classified case has ordinary decks next to it that
//! must stay quiet.

use super::tests::{fwd, run, signal};
use super::tests_residual::{pptx, pptx_theme, text_shape, A_NS, LAYOUT_REL, WHITE};

type Parts = Vec<(&'static str, String)>;

const BG1: &str = r#"<p:bgRef idx="1001"><a:schemeClr val="bg1"/></p:bgRef>"#;

/// A solid fill with scheme colour `name` and `transforms` inside.
fn scheme(name: &str, transforms: &str) -> String {
    format!(r#"<a:solidFill><a:schemeClr val="{name}">{transforms}</a:schemeClr></a:solidFill>"#)
}

fn srgb(hex: &str) -> String {
    format!(r#"<a:solidFill><a:srgbClr val="{hex}"/></a:solidFill>"#)
}

/// The light test theme with fill styles and master background `bg`:
/// style 1 is the placeholder colour, 2 a tinted placeholder, 3 a
/// gradient, 4 a picture; background styles: plain, shaded, gradient.
fn theme(bg: &str) -> Parts {
    let mut parts = pptx_theme(bg, "FFFFFF", "000000", "");
    let fmt = r#"<a:accent2><a:srgbClr val="ED7D31"/></a:accent2></a:clrScheme><a:fmtScheme name="F"><a:fillStyleLst><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"><a:tint val="20000"/></a:schemeClr></a:solidFill><a:gradFill><a:gsLst><a:gs pos="0"><a:schemeClr val="phClr"><a:lumMod val="110000"/></a:schemeClr></a:gs><a:gs pos="100000"><a:schemeClr val="phClr"><a:shade val="20000"/></a:schemeClr></a:gs></a:gsLst></a:gradFill><a:blipFill/></a:fillStyleLst><a:bgFillStyleLst><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"><a:shade val="5000"/></a:schemeClr></a:solidFill><a:gradFill><a:gsLst><a:gs pos="0"><a:schemeClr val="phClr"/></a:gs><a:gs pos="100000"><a:schemeClr val="tx1"/></a:gs></a:gsLst></a:gradFill></a:bgFillStyleLst></a:fmtScheme>"#;
    for (name, d) in &mut parts {
        if *name == "ppt/theme/theme1.xml" {
            *d = d.replace("</a:clrScheme>", fmt);
        }
    }
    parts
}

/// `n` values that do not compress to nothing (a package of repeated
/// markup is refused for its compression ratio before it is read).
fn noise(n: u64) -> impl Iterator<Item = u64> {
    (1..=n).map(|i| i.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 8)
}

fn deck(cs: &str, parts: &Parts) -> crate::Inspected {
    run(pptx(cs, &[LAYOUT_REL], parts), None)
}

fn tree(shapes: &str) -> String {
    format!("<p:spTree>{shapes}</p:spTree>")
}

#[track_caller]
fn hidden(r: &crate::Inspected, what: &str) {
    let d = signal(r, "doc.hidden_text").map(|s| s.detail.clone());
    assert!(
        d.as_ref().is_some_and(|d| d.contains(what)),
        "{what:?} not in {d:?}"
    );
}

#[track_caller]
fn quiet(r: &crate::Inspected) {
    for id in ["doc.hidden_text", "doc.hidden_content"] {
        let s = signal(r, id).map(|s| &s.detail);
        assert!(s.is_none(), "{id}: {s:?}");
    }
}

#[test]
fn pptx_transformed_colours_are_compared() {
    let parts = theme(BG1);
    let lighter80 = r#"<a:lumMod val="20000"/><a:lumOff val="80000"/>"#;
    let cases = [
        // Text and fill are the same tint of an accent colour.
        (scheme("accent1", lighter80), scheme("accent1", lighter80)),
        // White text on "Background 1, Darker 5%", and the reverse.
        (
            scheme("bg1", r#"<a:lumMod val="95000"/>"#),
            WHITE.to_string(),
        ),
        (
            WHITE.to_string(),
            scheme("bg1", r#"<a:lumMod val="95000"/>"#),
        ),
        // Black text whose transforms make it white.
        (
            WHITE.to_string(),
            scheme("tx1", r#"<a:lumMod val="0"/><a:lumOff val="100000"/>"#),
        ),
        (WHITE.to_string(), scheme("tx1", "<a:inv/>")),
        (WHITE.to_string(), scheme("accent1", r#"<a:tint val="0"/>"#)),
    ];
    for (fill, rpr) in cases {
        let r = deck(&tree(&text_shape(&fill, &rpr, "same colour")), &parts);
        assert!(fwd(&r).contains("same colour"));
        hidden(&r, "text coloured like its shape fill");
    }
    // On the slide background: the slide's own and the inherited one.
    let grey = scheme("bg1", r#"<a:lumMod val="95000"/>"#);
    let r = deck(&tree(&text_shape("", &grey, "t")), &parts);
    hidden(&r, "text coloured like the slide background");
    let bg = format!("<p:bg><p:bgPr>{grey}<a:effectLst/></p:bgPr></p:bg>");
    let r = deck(
        &format!("{bg}{}", tree(&text_shape("", WHITE, "t"))),
        &parts,
    );
    hidden(&r, "text coloured like the slide background");
    let master = theme(&format!("<p:bgPr>{grey}<a:effectLst/></p:bgPr>"));
    let r = deck(&tree(&text_shape("", WHITE, "t")), &master);
    hidden(&r, "text coloured like the slide background");
}

#[test]
fn pptx_readable_transformed_colours_are_not_flagged() {
    let parts = theme(BG1);
    let lighter80 = r#"<a:lumMod val="20000"/><a:lumOff val="80000"/>"#;
    let darker25 = r#"<a:lumMod val="75000"/>"#;
    for (fill, rpr) in [
        // Dark text on a light tint, white text on a dark shade.
        (scheme("accent1", lighter80), scheme("tx1", "")),
        (
            scheme("accent1", lighter80),
            scheme("tx1", r#"<a:lumMod val="65000"/><a:lumOff val="35000"/>"#),
        ),
        (scheme("accent1", darker25), WHITE.to_string()),
        (
            scheme("bg1", r#"<a:lumMod val="50000"/>"#),
            WHITE.to_string(),
        ),
        // Grey text on the white page.
        (
            String::new(),
            scheme("tx1", r#"<a:lumMod val="50000"/><a:lumOff val="50000"/>"#),
        ),
        // Red on dark blue, orange on light blue: alike in brightness
        // only, the reader sees them.
        (scheme("accent1", darker25), srgb("FF0000")),
        (
            scheme("accent1", r#"<a:lumMod val="100000"/>"#),
            scheme("accent2", r#"<a:lumMod val="75000"/>"#),
        ),
        // A transform Shield does not resolve, a colour that is none.
        (scheme("bg1", r#"<a:gamma/>"#), WHITE.to_string()),
        (
            scheme("bg1", r#"<a:redMod val="90000"/>"#),
            WHITE.to_string(),
        ),
        (scheme("bg1", r#"<a:lumMod val="x"/>"#), WHITE.to_string()),
        (scheme("nosuch", lighter80), WHITE.to_string()),
        (scheme("phClr", lighter80), WHITE.to_string()),
        // Inherited text colour.
        (scheme("bg1", r#"<a:lumMod val="95000"/>"#), String::new()),
    ] {
        quiet(&deck(&tree(&text_shape(&fill, &rpr, "readable")), &parts));
    }
}

/// `n` transforms on one colour: read in linear time, and a colour with
/// more of them than any editor writes is not resolved.
#[test]
fn pptx_many_transforms_are_bounded() {
    let parts = theme(BG1);
    let many: String = noise(100_000)
        .map(|v| format!(r#"<a:lumMod val="100000" n="{v:x}"/>"#))
        .collect();
    let t = std::time::Instant::now();
    let r = deck(
        &tree(&text_shape(WHITE, &scheme("bg1", &many), "t")),
        &parts,
    );
    assert!(t.elapsed() < std::time::Duration::from_secs(10));
    quiet(&r);
}

/// A shape with theme style `fill_ref` (the default of a drawn shape),
/// its own fill `fill`, and a run formatted by `rpr`.
fn styled_shape(fill: &str, fill_ref: &str, rpr: &str, text: &str) -> String {
    format!(
        r#"<p:sp><p:nvSpPr><p:cNvPr id="4" name="s"/></p:nvSpPr><p:spPr>{fill}</p:spPr><p:style><a:lnRef idx="2"><a:schemeClr val="accent1"><a:shade val="50000"/></a:schemeClr></a:lnRef>{fill_ref}<a:effectRef idx="0"><a:schemeClr val="accent1"/></a:effectRef><a:fontRef idx="minor"><a:schemeClr val="lt1"/></a:fontRef></p:style><p:txBody><a:p><a:r><a:rPr lang="en-US">{rpr}</a:rPr><a:t>{text}</a:t></a:r></a:p></p:txBody></p:sp>"#
    )
}

fn fill_ref(idx: &str, color: &str) -> String {
    format!(r#"<a:fillRef idx="{idx}"><a:schemeClr val="{color}"/></a:fillRef>"#)
}

#[test]
fn pptx_theme_styled_shape_fills_are_compared() {
    let parts = theme(BG1);
    let blue = srgb("4472C4");
    for (own, style, rpr) in [
        // The default shape: style 1 with accent 1.
        ("", fill_ref("1", "accent1"), blue.clone()),
        ("", fill_ref("1", "lt1"), WHITE.to_string()),
        // Style 2 tints the colour; background style 1.
        ("", fill_ref("2", "accent1"), WHITE.to_string()),
        ("", fill_ref("1001", "bg1"), WHITE.to_string()),
        // The colour given to the style carries a transform itself.
        (
            "",
            r#"<a:fillRef idx="1"><a:schemeClr val="dk1"><a:tint val="3000"/></a:schemeClr></a:fillRef>"#
                .to_string(),
            WHITE.to_string(),
        ),
        // The shape's own fill wins over the style.
        (WHITE, fill_ref("1", "accent1"), WHITE.to_string()),
    ] {
        let r = deck(&tree(&styled_shape(own, &style, &rpr, "hidden")), &parts);
        assert!(fwd(&r).contains("hidden"));
        hidden(&r, "text coloured like its shape fill");
    }
    // No fill of its own, over the white background.
    let r = deck(
        &tree(&styled_shape(
            "<a:noFill/>",
            &fill_ref("1", "accent1"),
            WHITE,
            "t",
        )),
        &parts,
    );
    hidden(&r, "text coloured like the slide background");
}

#[test]
fn pptx_default_shapes_are_not_flagged() {
    let parts = theme(BG1);
    let blue = srgb("4472C4");
    let black = scheme("tx1", "");
    for (own, style, rpr) in [
        // The default look: light text on the accent colour, inherited
        // or given.
        ("", fill_ref("1", "accent1"), String::new()),
        ("", fill_ref("1", "accent1"), WHITE.to_string()),
        ("", fill_ref("1", "lt1"), black.clone()),
        ("", fill_ref("2", "accent1"), black.clone()),
        // Own fills win.
        (blue.as_str(), fill_ref("1", "lt1"), WHITE.to_string()),
        ("<a:grpFill/>", fill_ref("1", "lt1"), WHITE.to_string()),
        ("<a:blipFill/>", fill_ref("1", "lt1"), WHITE.to_string()),
        ("<a:noFill/>", fill_ref("1", "tx1"), black.clone()),
        // A gradient and a picture style, a style the theme lacks.
        ("", fill_ref("3", "accent1"), blue.clone()),
        ("", fill_ref("4", "lt1"), WHITE.to_string()),
        ("", fill_ref("9", "lt1"), WHITE.to_string()),
        ("", fill_ref("1009", "lt1"), WHITE.to_string()),
        ("", r#"<a:fillRef idx="1"/>"#.to_string(), WHITE.to_string()),
    ] {
        quiet(&deck(
            &tree(&styled_shape(own, &style, &rpr, "readable")),
            &parts,
        ));
    }
}

#[test]
fn pptx_background_styles_are_resolved() {
    let light = theme(BG1);
    let on = |bg: &str, rpr: &str, parts: &Parts| {
        deck(
            &format!("{bg}{}", tree(&text_shape("", rpr, "words"))),
            parts,
        )
    };
    let black = scheme("tx1", "");
    // Background style 2 of the theme shades the colour to near black.
    let shaded = r#"<p:bgRef idx="1002"><a:schemeClr val="bg1"/></p:bgRef>"#;
    let own = format!("<p:bg>{shaded}</p:bg>");
    hidden(
        &on(&own, &srgb("303030"), &light),
        "text coloured like the slide background",
    );
    quiet(&on(&own, WHITE, &light));
    let master = theme(shaded);
    hidden(
        &on("", &srgb("303030"), &master),
        "text coloured like the slide background",
    );
    quiet(&on("", WHITE, &master));
    // A gradient background is not judged.
    let gradient = r#"<p:bgRef idx="1003"><a:schemeClr val="bg1"/></p:bgRef>"#;
    for rpr in [WHITE, black.as_str()] {
        quiet(&on(&format!("<p:bg>{gradient}</p:bg>"), rpr, &light));
        quiet(&on("", rpr, &theme(gradient)));
    }
}

/// The slide's own colour map and theme override decide what `bg1` and
/// `tx1` are on it.
#[test]
fn pptx_slide_colour_map_override_is_applied() {
    let parts = theme(BG1);
    let swap = |shapes: &str| {
        let bytes = format!(
            r#"{}</p:cSld><p:clrMapOvr><a:overrideClrMapping bg1="dk1" tx1="lt1" bg2="dk2" tx2="lt2" accent1="accent1" accent2="accent2"/></p:clrMapOvr><p:cSld>"#,
            tree(shapes)
        );
        deck(&bytes, &parts)
    };
    // The background is black there: white text is readable, black is not.
    quiet(&swap(&text_shape("", WHITE, "t")));
    quiet(&swap(&text_shape("", &scheme("tx1", ""), "t")));
    hidden(
        &swap(&text_shape("", &srgb("000000"), "t")),
        "text coloured like the slide background",
    );
}

/// A theme override of the slide replaces the colours of the master's
/// theme.
#[test]
fn pptx_slide_theme_override_is_applied() {
    let mut parts = theme(BG1);
    parts.push((
        "ppt/theme/themeOverride1.xml",
        format!(
            r#"<?xml version="1.0"?><a:themeOverride xmlns:a="{A_NS}"><a:clrScheme name="O"><a:dk1><a:srgbClr val="000000"/></a:dk1><a:lt1><a:srgbClr val="202020"/></a:lt1></a:clrScheme></a:themeOverride>"#
        ),
    ));
    let over = (
        "rIdOv",
        "themeOverride",
        "../theme/themeOverride1.xml",
        false,
    );
    let deck = |rpr: &str| {
        let t = tree(&text_shape("", rpr, "words"));
        run(pptx(&t, &[LAYOUT_REL, over], &parts), None)
    };
    quiet(&deck(WHITE));
    hidden(
        &deck(&srgb("101010")),
        "text coloured like the slide background",
    );
}

/// A theme with more fill styles than any editor writes.
#[test]
fn pptx_large_theme_is_bounded() {
    let mut parts = theme(BG1);
    let style: String = noise(20_000)
        .map(|v| format!(r#"<a:solidFill><a:schemeClr val="phClr"><a:tint val="90000" n="{v:x}{v:x}"/></a:schemeClr></a:solidFill>"#))
        .collect();
    for (name, d) in &mut parts {
        if *name == "ppt/theme/theme1.xml" {
            *d = d.replace("</a:fillStyleLst>", &format!("{style}</a:fillStyleLst>"));
        }
    }
    let shapes: String = noise(2_000)
        .map(|v| {
            let words = format!("{v:x} ").repeat(5);
            styled_shape("", &fill_ref("19000", "lt1"), WHITE, &words)
        })
        .collect();
    let t = std::time::Instant::now();
    let r = deck(&tree(&shapes), &parts);
    assert!(t.elapsed() < std::time::Duration::from_secs(10));
    quiet(&r);
}
