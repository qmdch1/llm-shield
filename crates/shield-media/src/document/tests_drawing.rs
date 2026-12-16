//! Hidden text by colour in presentations and Word documents: the colour
//! of a run and of what is drawn under it come from the theme, carry
//! transforms or belong to a table. Each classified case has ordinary
//! documents next to it that must stay quiet.

use super::tests::docs::*;
use super::tests::{fwd, run, run_cfg, signal};
use super::tests_residual::{
    pptx, pptx_theme, pptx_with_rels, text_shape, A_NS, LAYOUT_REL, P_NS, R_NS, WHITE,
};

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
        // A value that is none, a colour that is none.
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

const STYLE_ID: &str = "{5C22544A-7EE6-4342-B048-85BDC9FD1C3A}";

/// `ppt/tableStyles.xml` with the default table style (Medium Style 2,
/// Accent 1) as PowerPoint writes it, and the parts `extra` in it.
fn table_styles(extra: &str) -> Parts {
    let part = |name: &str, fill: &str| {
        // As in Office's styles: dark text, light in the accent parts.
        let text = match name {
            "wholeTbl" => {
                r#"<a:tcTxStyle><a:fontRef idx="minor"><a:prstClr val="black"/></a:fontRef><a:schemeClr val="dk1"/></a:tcTxStyle>"#
            }
            "band1H" | "band2H" => "",
            _ => {
                r#"<a:tcTxStyle b="on"><a:fontRef idx="minor"><a:prstClr val="black"/></a:fontRef><a:schemeClr val="lt1"/></a:tcTxStyle>"#
            }
        };
        format!(
            r#"<a:{name}>{text}<a:tcStyle><a:tcBdr><a:top><a:ln><a:solidFill><a:schemeClr val="lt1"/></a:solidFill></a:ln></a:top></a:tcBdr>{fill}</a:tcStyle></a:{name}>"#
        )
    };
    let fill = |t: &str| format!("<a:fill>{}</a:fill>", scheme("accent1", t));
    let mut style = [
        part("wholeTbl", &fill(r#"<a:tint val="20000"/>"#)),
        part("band1H", &fill(r#"<a:tint val="40000"/>"#)),
        part("band2H", ""),
        part("lastRow", &fill("")),
        part("firstCol", &fill("")),
        part("firstRow", &fill("")),
    ]
    .concat();
    style.push_str(extra);
    vec![(
        "ppt/tableStyles.xml",
        format!(
            r#"<?xml version="1.0"?><a:tblStyleLst xmlns:a="{A_NS}" def="{STYLE_ID}"><a:tblStyle styleId="{STYLE_ID}" styleName="Medium Style 2 - Accent 1">{style}</a:tblStyle><a:tblStyle styleId="{{2D5ABB26-0587-4C30-8999-92F81FD0307C}}" styleName="No Style, No Grid"><a:wholeTbl><a:tcStyle><a:tcBdr/><a:fill><a:noFill/></a:fill></a:tcStyle></a:wholeTbl></a:tblStyle></a:tblStyleLst>"#
        ),
    )]
}

/// A cell with a run formatted by `rpr` and the cell properties `tcpr`
/// (which follow the text in the file).
fn cell(rpr: &str, text: &str, tcpr: &str) -> String {
    format!(
        r#"<a:tc><a:txBody><a:bodyPr/><a:p><a:r><a:rPr>{rpr}</a:rPr><a:t>{text}</a:t></a:r></a:p></a:txBody><a:tcPr><a:lnL><a:solidFill><a:srgbClr val="FFFFFF"/></a:solidFill></a:lnL>{tcpr}</a:tcPr></a:tc>"#
    )
}

fn table(flags: &str, style: &str, rows: &[Vec<String>]) -> String {
    let cols = r#"<a:gridCol w="100"/>"#.repeat(rows[0].len());
    let rows: String = rows
        .iter()
        .map(|r| format!(r#"<a:tr h="100">{}</a:tr>"#, r.concat()))
        .collect();
    let style = if style.is_empty() {
        String::new()
    } else {
        format!("<a:tableStyleId>{style}</a:tableStyleId>")
    };
    format!(
        r#"<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="5" name="tbl"/></p:nvGraphicFramePr><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/table"><a:tbl><a:tblPr {flags}>{style}</a:tblPr><a:tblGrid>{cols}</a:tblGrid>{rows}</a:tbl></a:graphicData></a:graphic></p:graphicFrame>"#
    )
}

/// The deck with the table-style part; the presentation points at it.
fn table_deck(shapes: &str, extra: &str) -> crate::Inspected {
    let mut parts = theme(BG1);
    parts.extend(table_styles(extra));
    let pres_rels = rels(&[
        ("rId1", "slide", "slides/slide1.xml", false),
        ("rId9", "tableStyles", "tableStyles.xml", false),
    ]);
    let bytes = pptx_with_rels(&tree(shapes), &[LAYOUT_REL], &parts, &pres_rels);
    run(bytes, None)
}

const FLAGS: &str = r#"firstRow="1" bandRow="1""#;

#[test]
fn pptx_text_coloured_like_its_table_cell_is_hidden() {
    let what = "text coloured like its table cell";
    let light = r#"<a:lumMod val="20000"/><a:lumOff val="80000"/>"#;
    // The cell's own fill, which follows the text in the file.
    for (rpr, own) in [
        (WHITE.to_string(), WHITE.to_string()),
        (
            WHITE.to_string(),
            scheme("bg1", r#"<a:lumMod val="95000"/>"#),
        ),
        (scheme("accent1", light), scheme("accent1", light)),
    ] {
        for style in ["", STYLE_ID] {
            let t = table(FLAGS, style, &[vec![cell(&rpr, "cell words", &own)]]);
            let r = table_deck(&t, "");
            assert!(fwd(&r).contains("cell words"));
            hidden(&r, what);
        }
    }
    // The table style: header, banded row, whole table, last row, first
    // column.
    let plain = |n: usize| vec![cell("", "x", ""); n];
    let blue = srgb("4472C4");
    let with = |row: usize, col: usize, rpr: &str| {
        let mut rows = vec![plain(2), plain(2), plain(2), plain(2)];
        rows[row][col] = cell(rpr, "words", "");
        rows
    };
    for (flags, row, col, rpr) in [
        (FLAGS, 0, 1, blue.as_str()),
        (FLAGS, 2, 0, WHITE),           // E9EBF5
        (FLAGS, 1, 0, &srgb("CFD5EA")), // band1H
        ("", 1, 1, WHITE),              // whole table
        (r#"lastRow="1""#, 3, 0, blue.as_str()),
        (r#"firstCol="1" bandRow="1""#, 1, 0, blue.as_str()),
    ] {
        let r = table_deck(&table(flags, STYLE_ID, &with(row, col, rpr)), "");
        hidden(&r, what);
    }
}

#[test]
fn pptx_ordinary_tables_are_not_flagged() {
    let blue = srgb("4472C4");
    let black = scheme("tx1", "");
    let row = |rpr: &str| vec![cell(rpr, "a", ""), cell(rpr, "b", "")];
    // Header with white text, banded rows with dark text, given or
    // inherited.
    for (head, body) in [(WHITE, black.as_str()), ("", "")] {
        let rows = [row(head), row(body), row(body), row(body)];
        quiet(&table_deck(&table(FLAGS, STYLE_ID, &rows), ""));
    }
    let white_rows = [row(WHITE), row(WHITE)];
    // A total row and a first column in the accent colour.
    for flags in [
        r#"firstRow="1" lastRow="1""#,
        r#"firstRow="1" firstCol="1" lastRow="1""#,
    ] {
        let rows = [row(WHITE), row(black.as_str()), row(WHITE)];
        let rows = if flags.contains("firstCol") {
            let mut r = rows;
            r[1][0] = cell(WHITE, "a", "");
            r
        } else {
            rows
        };
        quiet(&table_deck(&table(flags, STYLE_ID, &rows), ""));
    }
    // A style the file does not define, no style, a style given in the
    // table itself: not judged.
    for style in ["", "{11111111-2222-3333-4444-555555555555}"] {
        quiet(&table_deck(&table(FLAGS, style, &white_rows), ""));
    }
    // Own fills win over the style; pictures are not judged.
    for own in [blue.as_str(), "<a:blipFill/>", "<a:gradFill/>"] {
        let t = table("", STYLE_ID, &[vec![cell(WHITE, "a", own)]]);
        quiet(&table_deck(&t, ""));
    }
    // Two parts of the style that meet in one cell and disagree.
    let grey = format!(
        "<a:lastCol><a:tcStyle><a:fill>{}</a:fill></a:tcStyle></a:lastCol>",
        srgb("FFFFFF")
    );
    let rows = [row(WHITE), vec![cell("", "a", ""), cell("", "b", "")]];
    quiet(&table_deck(
        &table(r#"firstRow="1" lastCol="1""#, STYLE_ID, &rows),
        &grey,
    ));
}

/// A cell without a fill shows the slide background, or what is drawn
/// under the table.
#[test]
fn pptx_transparent_table_cells_show_the_slide() {
    let none = "{2D5ABB26-0587-4C30-8999-92F81FD0307C}";
    let what = "text coloured like the slide background";
    for (style, own) in [(none, ""), ("", "<a:noFill/>"), (none, "<a:noFill/>")] {
        let t = table("", style, &[vec![cell(WHITE, "words", own)]]);
        hidden(&table_deck(&t, ""), what);
        let r = table_deck(
            &format!("{}{t}", text_shape(&srgb("203864"), "", "panel")),
            "",
        );
        assert!(signal(&r, "doc.hidden_text").is_none());
        assert!(signal(&r, "doc.hidden_content").is_some_and(|s| s.detail.contains(what)));
        let t = table("", style, &[vec![cell(&scheme("tx1", ""), "words", own)]]);
        quiet(&table_deck(&t, ""));
    }
}

/// A large table in a large style list stays linear.
#[test]
fn pptx_large_table_is_bounded() {
    let rows: Vec<Vec<String>> = (0..500)
        .map(|_| {
            noise(20)
                .map(|v| cell(&srgb("000000"), &format!("{v:x}"), ""))
                .collect()
        })
        .collect();
    let t0 = std::time::Instant::now();
    quiet(&table_deck(&table(FLAGS, STYLE_ID, &rows[..1]), ""));
    let r = table_deck(&table(r#"bandRow="1""#, STYLE_ID, &rows), "");
    assert!(t0.elapsed() < std::time::Duration::from_secs(20));
    quiet(&r);
}

fn gradient(stops: &[&str]) -> String {
    let gs: String = stops
        .iter()
        .enumerate()
        .map(|(i, c)| format!(r#"<a:gs pos="{}">{c}</a:gs>"#, i * 50_000))
        .collect();
    format!(
        r#"<a:gradFill rotWithShape="1"><a:gsLst>{gs}</a:gsLst><a:lin ang="5400000" scaled="0"/></a:gradFill>"#
    )
}

#[test]
fn pptx_gradient_of_the_text_colour_is_a_plain_fill() {
    let parts = theme(BG1);
    let white = r#"<a:srgbClr val="FFFFFF"/>"#;
    let off = r#"<a:schemeClr val="bg1"><a:lumMod val="95000"/></a:schemeClr>"#;
    let near = gradient(&[white, off, white]);
    let r = deck(&tree(&text_shape(&near, WHITE, "words")), &parts);
    hidden(&r, "text coloured like its shape fill");
    let bg = format!("<p:bg><p:bgPr>{near}</p:bgPr></p:bg>");
    let r = deck(
        &format!("{bg}{}", tree(&text_shape("", WHITE, "words"))),
        &parts,
    );
    hidden(&r, "text coloured like the slide background");
    let r = table_deck(&table("", "", &[vec![cell(WHITE, "words", &near)]]), "");
    hidden(&r, "text coloured like its table cell");
}

#[test]
fn pptx_other_gradients_and_pictures_are_not_flagged() {
    let parts = theme(BG1);
    let white = r#"<a:srgbClr val="FFFFFF"/>"#;
    let black = r#"<a:srgbClr val="000000"/>"#;
    let clear = r#"<a:srgbClr val="FFFFFF"><a:alpha val="0"/></a:srgbClr>"#;
    let unknown = r#"<a:schemeClr val="nosuch"/>"#;
    for fill in [
        gradient(&[white, black]),
        gradient(&[white, black, white]),
        gradient(&[white, clear]),
        gradient(&[white, unknown]),
        gradient(&[]),
        gradient(&[white; 400]),
        "<a:blipFill/>".into(),
        "<a:pattFill><a:fgClr><a:srgbClr val=\"FFFFFF\"/></a:fgClr></a:pattFill>".into(),
    ] {
        quiet(&deck(&tree(&text_shape(&fill, WHITE, "words")), &parts));
        let dark = gradient(&[white, white]);
        quiet(&deck(
            &tree(&text_shape(&dark, &scheme("tx1", ""), "words")),
            &parts,
        ));
    }
}

/// A DOCX with the Office theme, `styles` in `styles.xml` and colour
/// mapping `map` in its settings.
fn word(body: &str, styles: &str, map: &str) -> crate::Inspected {
    run(word_bytes(body, styles, map), None)
}

fn word_bytes(body: &str, styles: &str, map: &str) -> Vec<u8> {
    let theme = theme(BG1)
        .into_iter()
        .find(|(n, _)| n.ends_with("theme1.xml"))
        .expect("theme")
        .1;
    let parts = [
        ("word/theme/theme1.xml", theme),
        (
            "word/styles.xml",
            format!(r#"<?xml version="1.0"?><w:styles xmlns:w="{W_NS}">{styles}</w:styles>"#),
        ),
        (
            "word/settings.xml",
            format!(r#"<?xml version="1.0"?><w:settings xmlns:w="{W_NS}">{map}</w:settings>"#),
        ),
    ];
    let doc_rels = [
        ("rId1", "theme", "theme/theme1.xml", false),
        ("rId2", "styles", "styles.xml", false),
        ("rId3", "settings", "settings.xml", false),
    ];
    docx(body, &parts, &doc_rels)
}

fn word_run(color: &str, text: &str) -> String {
    format!(
        "<w:p><w:r><w:rPr><w:color {color}/></w:rPr><w:t xml:space=\"preserve\">{text}</w:t></w:r></w:p>"
    )
}

const LIKE_BG: &str = "text coloured like its background";

#[test]
fn docx_theme_colours_are_compared() {
    // The theme colour decides, not the value kept next to it.
    for color in [
        r#"w:val="000000" w:themeColor="background1""#,
        r#"w:val="auto" w:themeColor="light1""#,
        r#"w:val="000000" w:themeColor="background1" w:themeShade="F2""#,
        r#"w:val="000000" w:themeColor="text1" w:themeTint="0A""#,
    ] {
        let r = word(&word_run(color, "white words"), "", "");
        assert!(fwd(&r).contains("white words"));
        hidden(&r, LIKE_BG);
    }
    // Shading by a theme colour, and a colour from a style.
    let shaded = |shd: &str, color: &str| {
        format!(
            "<w:p><w:pPr><w:shd w:val=\"clear\" {shd}/></w:pPr><w:r><w:rPr><w:color {color}/></w:rPr><w:t>words</w:t></w:r></w:p>"
        )
    };
    let light = r#"w:fill="000000" w:themeFill="accent1" w:themeFillTint="33""#;
    hidden(&word(&shaded(light, r#"w:val="D9E2F3""#), "", ""), LIKE_BG);
    let style = r#"<w:style w:type="paragraph" w:styleId="P"><w:rPr><w:color w:val="000000" w:themeColor="background1"/></w:rPr></w:style>"#;
    let body = r#"<w:p><w:pPr><w:pStyle w:val="P"/></w:pPr><w:r><w:t>words</w:t></w:r></w:p>"#;
    hidden(&word(body, style, ""), LIKE_BG);
    // The settings map the background to a dark colour.
    let map = r#"<w:clrSchemeMapping w:bg1="dark1" w:t1="light1"/>"#;
    let white = word_run(r#"w:val="000000" w:themeColor="text1""#, "words");
    hidden(&word(&white, "", map), LIKE_BG);
}

#[test]
fn docx_readable_theme_colours_are_not_flagged() {
    for color in [
        r#"w:val="000000" w:themeColor="text1""#,
        r#"w:val="2F5496" w:themeColor="accent1" w:themeShade="BF""#,
        r#"w:val="7F7F7F" w:themeColor="text1" w:themeTint="80""#,
        r#"w:val="auto""#,
        r#"w:val="000000" w:themeColor="nosuch""#,
    ] {
        quiet(&word(&word_run(color, "words"), "", ""));
    }
    // White on a dark theme shading; the stored fill is rounded otherwise.
    let body = r#"<w:p><w:pPr><w:shd w:val="clear" w:fill="1F3763" w:themeFill="accent1" w:themeFillShade="80"/></w:pPr><w:r><w:rPr><w:color w:val="FFFFFF" w:themeColor="background1"/></w:rPr><w:t>words</w:t></w:r></w:p>"#;
    quiet(&word(body, "", ""));
}

/// Table styles like Word's "Grid Table 4 - Accent 1": an accent header,
/// total row and first column, light bands; `Child` inherits them.
fn word_table_styles() -> String {
    let part = |kind: &str, shd: &str| {
        format!(
            r#"<w:tblStylePr w:type="{kind}"><w:rPr><w:b/></w:rPr><w:tcPr><w:tcBorders/><w:shd w:val="clear" w:color="auto" {shd}/></w:tcPr></w:tblStylePr>"#
        )
    };
    let accent = r#"w:fill="4472C4" w:themeFill="accent1""#;
    let light = r#"w:fill="D9E2F3" w:themeFill="accent1" w:themeFillTint="33""#;
    format!(
        r#"<w:style w:type="table" w:styleId="Grid4"><w:name w:val="Grid Table 4 Accent 1"/><w:tblPr><w:tblStyleRowBandSize w:val="1"/></w:tblPr>{}{}{}</w:style><w:style w:type="table" w:styleId="Child"><w:basedOn w:val="Grid4"/></w:style><w:style w:type="table" w:styleId="Dark"><w:tcPr><w:shd w:val="clear" w:fill="203864"/></w:tcPr></w:style>"#,
        part("firstRow", accent),
        part("lastRow", accent),
        part("band1Horz", light),
    )
}

/// A Word table of one column; each row is a run colour and cell
/// properties.
fn word_table(style: &str, look: &str, rows: &[(&str, &str)]) -> String {
    let rows: String = rows
        .iter()
        .map(|(color, tcpr)| {
            format!(
                "<w:tr><w:tc><w:tcPr><w:tcW w:w=\"100\"/>{tcpr}</w:tcPr>{}</w:tc></w:tr>",
                word_run(color, "words")
            )
        })
        .collect();
    format!(
        r#"<w:tbl><w:tblPr><w:tblStyle w:val="{style}"/>{look}</w:tblPr><w:tblGrid><w:gridCol w:w="100"/></w:tblGrid>{rows}</w:tbl>"#
    )
}

const LOOK_TOTAL: &str = r#"<w:tblLook w:val="0460" w:firstRow="1" w:lastRow="1" w:firstColumn="0" w:lastColumn="0" w:noHBand="0" w:noVBand="1"/>"#;
/// Without the attributes newer versions of Word add.
const LOOK: &str = r#"<w:tblLook w:val="0420"/>"#;

#[test]
fn docx_text_coloured_like_its_table_style_is_hidden() {
    let blue = r#"w:val="4472C4""#;
    let none = r#"w:val="000000""#;
    let light = r#"w:val="D9E2F3""#;
    for (style, look, rows) in [
        ("Grid4", LOOK, vec![(blue, ""), (none, "")]),
        ("Child", LOOK, vec![(blue, ""), (none, "")]),
        ("Grid4", LOOK, vec![(none, ""), (light, ""), (none, "")]),
        // The last row shows only when the table ends.
        (
            "Grid4",
            LOOK_TOTAL,
            vec![(none, ""), (none, ""), (blue, "")],
        ),
        ("Dark", "", vec![(r#"w:val="203864""#, "")]),
        // Own shading wins over the style.
        (
            "Dark",
            LOOK,
            vec![(
                r#"w:val="FFFFFF""#,
                r#"<w:shd w:val="clear" w:fill="FFFFFF"/>"#,
            )],
        ),
    ] {
        let r = word(&word_table(style, look, &rows), &word_table_styles(), "");
        assert!(fwd(&r).contains("words"));
        hidden(&r, &format!("{LIKE_BG}: 5 chars"));
    }
}

#[test]
fn docx_ordinary_styled_tables_are_not_flagged() {
    let white = r#"w:val="FFFFFF" w:themeColor="background1""#;
    let black = r#"w:val="000000""#;
    let blue = r#"w:val="4472C4""#;
    for (style, look, rows) in [
        // White header and total, dark text in the bands.
        ("Grid4", LOOK, vec![(white, ""), (black, ""), (black, "")]),
        (
            "Grid4",
            LOOK_TOTAL,
            vec![(white, ""), (black, ""), (black, ""), (white, "")],
        ),
        // Accent text in a row that is not the last one.
        (
            "Grid4",
            LOOK_TOTAL,
            vec![(white, ""), (blue, ""), (blue, ""), (white, "")],
        ),
        ("Dark", "", vec![(white, "")]),
        // Red on dark blue is readable.
        ("Dark", "", vec![(r#"w:val="FF0000""#, "")]),
        // Without the table's own word on the parts it uses.
        ("Grid4", "", vec![(white, ""), (black, "")]),
        ("None", LOOK, vec![(black, ""), (blue, "")]),
    ] {
        quiet(&word(
            &word_table(style, look, &rows),
            &word_table_styles(),
            "",
        ));
    }
    // White text in a plain table is white on the page, also inside a
    // table cell without a fill.
    let inner = word_table("None", LOOK, &[(white, "")]);
    hidden(&word(&inner, &word_table_styles(), ""), LIKE_BG);
    let outer = |style: &str| {
        format!(
            r#"<w:tbl><w:tblPr><w:tblStyle w:val="{style}"/></w:tblPr><w:tr><w:tc>{inner}<w:p/></w:tc></w:tr></w:tbl>"#
        )
    };
    hidden(&word(&outer("None"), &word_table_styles(), ""), LIKE_BG);
    quiet(&word(&outer("Dark"), &word_table_styles(), ""));
}

/// The dearest theme and table styles that are still resolved, named by
/// every shape and table of a large slide: each use costs a bounded
/// number of steps, and a table style is resolved once per slide.
#[test]
fn pptx_costly_styles_are_bounded() {
    let op = r#"<a:satMod val="99000"/><a:tint val="99000"/>"#.repeat(4);
    let stop = format!(r#"<a:gs pos="0"><a:schemeClr val="phClr">{op}</a:schemeClr></a:gs>"#);
    let grad = format!(
        "<a:gradFill><a:gsLst>{}</a:gsLst></a:gradFill>",
        stop.repeat(16)
    );
    let mut parts = theme(BG1);
    for (name, d) in &mut parts {
        if *name == "ppt/theme/theme1.xml" {
            *d = d.replace("<a:fillStyleLst>", &format!("<a:fillStyleLst>{grad}"));
        }
    }
    let shapes: String = noise(10_000)
        .map(|v| {
            let words = format!("{v:x} {:x}", v.rotate_left(17));
            styled_shape("", &fill_ref("1", "accent1"), &srgb("000000"), &words)
        })
        .collect();
    let t = std::time::Instant::now();
    quiet(&deck(&tree(&shapes), &parts));
    let tables: String = noise(10_000)
        .map(|v| {
            let words = format!("{v:x} {:x}", v.rotate_left(17));
            table(FLAGS, STYLE_ID, &[vec![cell(&srgb("FFFFFF"), &words, "")]])
        })
        .collect();
    quiet(&table_deck(&tables, ""));
    assert!(t.elapsed() < std::time::Duration::from_secs(60));
}

/// A presentation and a Word document that use every reader of this
/// file: seeds for the mutation harness.
pub(super) fn mutation_seeds() -> [Vec<u8>; 2] {
    let white = r#"<a:srgbClr val="FFFFFF"/>"#;
    let marked = format!("{WHITE}<a:highlight>{white}</a:highlight>");
    let faint = translucent("000000", "9000");
    let rows = [
        vec![cell(WHITE, "a", ""), cell("", "b", &gradient(&[white; 2]))],
        vec![cell(WHITE, "c", "<a:noFill/>"), cell(WHITE, "d", "")],
    ];
    let shapes = format!(
        "{}{}{}{}{}",
        text_shape(&translucent("4472C4", "40000"), &marked, "marked"),
        text_shape("", &faint, "faint"),
        styled_shape("", &fill_ref("2", "accent1"), WHITE, "styled"),
        styled_shape("", &fill_ref("3", "accent1"), WHITE, "gradient"),
        table(r#"firstRow="1" lastCol="1" bandRow="1""#, STYLE_ID, &rows),
    );
    // Groups, patterns, names and transforms, inherited colours, effects
    // and a style in the table.
    let pattern = patterned("pct20", "FFFFFF", "F2F2F2");
    let named = r#"<a:solidFill><a:prstClr val="ltGray"><a:inv/><a:gamma/><a:redMod val="90000"/><a:gray/></a:prstClr></a:solidFill>"#;
    let halo = format!(r#"{WHITE}<a:effectLst><a:glow rad="50800">{white}</a:glow></a:effectLst>"#);
    let own = format!(
        "<a:tableStyle><a:tblBg><a:fill>{WHITE}</a:fill></a:tblBg><a:wholeTbl><a:tcTxStyle>{white}</a:tcTxStyle><a:tcStyle><a:fill><a:noFill/></a:fill></a:tcStyle></a:wholeTbl></a:tableStyle></a:tblPr>"
    );
    let shapes = format!(
        "{shapes}<p:grpSp><p:grpSpPr>{pattern}</p:grpSpPr>{}{}</p:grpSp>{}{}",
        text_shape("<a:grpFill/>", named, "grouped"),
        text_shape("", &halo, "glow"),
        plain_shape(Some(r#"type="title""#), "", "", &level(1, WHITE), ""),
        table("", "", &[vec![cell("", "own", "")]]).replace("</a:tblPr>", &own),
    );
    let mut parts = theme(BG1);
    parts.extend(table_styles(""));
    let pres_rels = rels(&[
        ("rId1", "slide", "slides/slide1.xml", false),
        ("rId9", "tableStyles", "tableStyles.xml", false),
    ]);
    let deck = pptx_with_rels(&tree(&shapes), &[LAYOUT_REL], &parts, &pres_rels);
    let white = r#"w:val="FFFFFF" w:themeColor="background1" w:themeShade="F2""#;
    let text = word_run(white, "boxed");
    let effects = w14_fill(r#"srgbClr w14:val="FFFFFF""#, "90000");
    let body = [
        word_table("Child", LOOK_TOTAL, &[(white, ""), (white, "")]),
        text_box("<a:noFill/>", "", &text),
        text_box("", &wps_style("1", "bg1"), &text),
        vml_box(r#"filled="t""#, r#"<v:fill opacity=".5"/>"#, &text, ""),
        word_para(r#"<w:pStyle w:val="Child"/>"#, ""),
        w14_run("", &effects),
        word_para(r#"<w:shd w:val="pct12" w:color="auto" w:fill="F2F2F2"/>"#, ""),
        word_para(r#"<w:shd w:val="diagStripe" w:color="white"/>"#, ""),
        word_table("Text", LOOK, &[("", "")]),
        format!(
            r#"<w:p><w:r><w:drawing><wpg:wgp xmlns:wpg="urn:g" {WPS}><wpg:grpSpPr>{pattern}</wpg:grpSpPr><wps:wsp><wps:spPr><a:grpFill/></wps:spPr><wps:txbx><w:txbxContent>{text}</w:txbxContent></wps:txbx></wps:wsp></wpg:wgp></w:drawing></w:r></w:p>"#
        ),
    ]
    .concat();
    let coloured = r#"<w:style w:type="table" w:styleId="Text"><w:rPr><w:color w:val="FFFFFF"/></w:rPr></w:style>"#;
    let styles = format!("{}{SHADED_STYLES}{coloured}", word_table_styles());
    let map = r#"<w:clrSchemeMapping w:bg1="light1" w:t1="dark1"/>"#;
    [deck, word_bytes(&body, &styles, map)]
}

/// Two plain colours that are alike in brightness only: the reader tells
/// them apart by hue.
#[test]
fn plain_colours_of_different_hue_are_not_flagged() {
    let parts = theme(BG1);
    for (text, fill) in [
        ("FF0000", "004C00"), // red on green
        ("FF0000", "2F5597"), // red on dark blue
        ("ED7D31", "5B9BD5"), // orange on light blue
        ("7F6000", "4472C4"), // gold on blue
        ("FF0000", "363636"), // red on dark grey
    ] {
        quiet(&deck(
            &tree(&text_shape(&srgb(fill), &srgb(text), "words")),
            &parts,
        ));
        let body = format!(
            r#"<w:p><w:pPr><w:shd w:val="clear" w:fill="{fill}"/></w:pPr><w:r><w:rPr><w:color w:val="{text}"/></w:rPr><w:t>words</w:t></w:r></w:p>"#
        );
        quiet(&word(&body, "", ""));
    }
    // The same hue, near greys, and any hue next to white or black.
    for (text, fill) in [
        ("FF0000", "E01010"),
        ("4472C4", "5078B8"),
        ("606A60", "6A6064"),
        ("FFFF80", "FFFFFF"),
        ("9BFFFF", "FFFFFF"),
        ("5AFFFF", "F2F2F2"),
        ("600000", "000000"),
        ("0000A0", "101010"),
    ] {
        hidden(
            &deck(
                &tree(&text_shape(&srgb(fill), &srgb(text), "words")),
                &parts,
            ),
            "text coloured like its shape fill",
        );
    }
}

/// A fill of `hex` with opacity `alpha` (thousandths of a percent).
fn translucent(hex: &str, alpha: &str) -> String {
    format!(
        r#"<a:solidFill><a:srgbClr val="{hex}"><a:alpha val="{alpha}"/></a:srgbClr></a:solidFill>"#
    )
}

const PIC: &str = r#"<p:pic><p:nvPicPr><p:cNvPr id="3" name="p"/></p:nvPicPr></p:pic>"#;

#[test]
fn pptx_translucent_fills_are_blended() {
    let light = theme(BG1);
    let dark = theme(r#"<p:bgRef idx="1001"><a:schemeClr val="tx1"/></p:bgRef>"#);
    let on =
        |fill: &str, rpr: &str, parts: &Parts| deck(&tree(&text_shape(fill, rpr, "words")), parts);
    let what = "text coloured like its shape fill";
    // What the reader sees is the blend with the slide.
    hidden(&on(&translucent("FFFFFF", "50000"), WHITE, &light), what);
    hidden(&on(&translucent("000000", "8000"), WHITE, &light), what);
    let grey = srgb("808080");
    hidden(&on(&translucent("000000", "50000"), &grey, &light), what);
    quiet(&on(&translucent("FFFFFF", "20000"), WHITE, &dark));
    quiet(&on(&translucent("000000", "50000"), WHITE, &light));
    quiet(&on(
        &translucent("000000", "50000"),
        &srgb("000000"),
        &light,
    ));
    // Opaque but for a trace: the fill itself.
    hidden(&on(&translucent("FFFFFF", "90000"), WHITE, &dark), what);
    // Fully transparent: the slide.
    quiet(&on(&translucent("FFFFFF", "0"), WHITE, &dark));
    // Over a background that is not known, or through a theme style.
    let pic_bg = "<p:bg><p:bgPr><a:blipFill/></p:bgPr></p:bg>";
    let veil = text_shape(&translucent("FFFFFF", "50000"), WHITE, "words");
    quiet(&deck(&format!("{pic_bg}{}", tree(&veil)), &light));
    let style = r#"<a:fillRef idx="1"><a:srgbClr val="FFFFFF"><a:alpha val="20000"/></a:srgbClr></a:fillRef>"#;
    quiet(&deck(&tree(&styled_shape("", style, WHITE, "t")), &dark));
    // Over a picture it may be readable: Medium. A picture drawn later is
    // not under it.
    let r = deck(&tree(&format!("{PIC}{veil}")), &light);
    assert!(signal(&r, "doc.hidden_text").is_none());
    assert!(signal(&r, "doc.hidden_content").is_some_and(|s| s.detail.contains("over a picture")));
    hidden(&deck(&tree(&format!("{veil}{PIC}")), &light), what);
    // In a table cell.
    let own = |fill: &str| table("", "", &[vec![cell(WHITE, "words", fill)]]);
    hidden(
        &table_deck(&own(&translucent("FFFFFF", "50000")), ""),
        "text coloured like the slide background",
    );
    quiet(&table_deck(&own(&translucent("000000", "50000")), ""));
}

#[test]
fn pptx_transparent_text_is_hidden() {
    let parts = theme(BG1);
    let what = "transparent text";
    let black = |a: &str| translucent("000000", a);
    let stop = |a: &str| format!(r#"<a:srgbClr val="000000"><a:alpha val="{a}"/></a:srgbClr>"#);
    let line = |fill: &str| format!(r#"<a:ln w="9525">{fill}</a:ln>"#);
    let cases = [
        black("0"),
        black("5000"),
        "<a:noFill/>".to_string(),
        format!("{}<a:noFill/>", line("<a:noFill/>")),
        format!("{}<a:noFill/>", line(&black("3000"))),
        gradient(&[&stop("0"), &stop("0")]),
        scheme("tx1", r#"<a:alpha val="50000"/><a:alphaMod val="10000"/>"#),
    ];
    for rpr in &cases {
        // Whatever is under it: the page, a dark shape, a picture fill.
        for fill in ["", &srgb("203864"), "<a:blipFill/>"] {
            let r = deck(&tree(&text_shape(fill, rpr, "unseen words")), &parts);
            assert!(fwd(&r).contains("unseen words"));
            hidden(&r, what);
        }
        let t = table("", "", &[vec![cell(rpr, "unseen words", "")]]);
        hidden(&table_deck(&t, ""), what);
    }
    // So translucent that the blend is the colour under it.
    let pale = translucent("808080", "20000");
    hidden(
        &deck(&tree(&text_shape("", &pale, "words")), &parts),
        "text coloured like the slide background",
    );
    // An outline in the colour of the page.
    let r = deck(
        &tree(&text_shape(
            "",
            &format!("{}<a:noFill/>", line(WHITE)),
            "words",
        )),
        &parts,
    );
    hidden(&r, "text coloured like the slide background");
}

#[test]
fn pptx_readable_translucent_and_outlined_text_is_not_flagged() {
    let parts = theme(BG1);
    let outline = |fill: &str| format!(r#"<a:ln w="9525">{}</a:ln>{fill}"#, srgb("000000"));
    for (fill, rpr) in [
        // Semi-transparent decoration.
        ("", translucent("000000", "15000")),
        ("", translucent("4472C4", "40000")),
        ("<a:blipFill/>", translucent("FFFFFF", "30000")),
        // Hollow letters.
        ("", outline("<a:noFill/>")),
        ("", outline(WHITE)),
        (WHITE, outline(WHITE)),
        ("", outline(&translucent("FFFFFF", "0"))),
        // A fading gradient, a picture in the letters.
        (
            "",
            gradient(&[
                r#"<a:srgbClr val="000000"/>"#,
                r#"<a:srgbClr val="000000"><a:alpha val="0"/></a:srgbClr>"#,
            ]),
        ),
        ("", "<a:blipFill/>".to_string()),
    ] {
        quiet(&deck(&tree(&text_shape(fill, &rpr, "words")), &parts));
        let t = table("", "", &[vec![cell(&rpr, "words", fill)]]);
        quiet(&table_deck(&t, ""));
    }
}

const W14: &str = r#"xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml""#;

fn w14_run(color: &str, effects: &str) -> String {
    format!("<w:p {W14}><w:r><w:rPr>{color}{effects}</w:rPr><w:t>unseen words</w:t></w:r></w:p>")
}

/// `w14:alpha` is the transparency, not the opacity.
fn w14_fill(color: &str, alpha: &str) -> String {
    format!(
        r#"<w14:textFill><w14:solidFill><w14:{color}><w14:alpha w14:val="{alpha}"/></w14:{}></w14:solidFill></w14:textFill>"#,
        color.split(' ').next().unwrap_or("")
    )
}

#[test]
fn docx_transparent_text_is_hidden() {
    let black = r#"<w:color w:val="000000"/>"#;
    let full = w14_fill(r#"srgbClr w14:val="000000""#, "100000");
    let none = "<w14:textFill><w14:noFill/></w14:textFill>".to_string();
    for color in ["", black] {
        for effects in [&full, &none] {
            let r = word(&w14_run(color, effects), "", "");
            assert!(fwd(&r).contains("unseen words"));
            hidden(&r, "transparent text");
        }
    }
    // From a style.
    let style = format!(
        r#"<w:style {W14} w:type="character" w:styleId="C"><w:rPr>{black}{none}</w:rPr></w:style>"#
    );
    let styled = r#"<w:p><w:r><w:rPr><w:rStyle w:val="C"/></w:rPr><w:t>words</w:t></w:r></w:p>"#;
    hidden(&word(styled, &style, ""), "transparent text");
    // The fill of the letters decides, as Word draws it.
    let white = w14_fill(r#"schemeClr w14:val="bg1""#, "0");
    hidden(&word(&w14_run(black, &white), "", ""), LIKE_BG);
}

#[test]
fn docx_readable_text_effects_are_not_flagged() {
    let black = r#"<w:color w:val="000000"/>"#;
    let white = r#"<w:color w:val="FFFFFF"/>"#;
    let line = r#"<w14:textOutline w14:w="9525"><w14:solidFill><w14:schemeClr w14:val="accent1"/></w14:solidFill></w14:textOutline>"#;
    let no_line = "<w14:textOutline><w14:noFill/></w14:textOutline>";
    let none = "<w14:textFill><w14:noFill/></w14:textFill>";
    let white_fill = w14_fill(r#"srgbClr w14:val="FFFFFF""#, "0");
    for (color, effects) in [
        (black, w14_fill(r#"srgbClr w14:val="000000""#, "0")),
        (black, w14_fill(r#"srgbClr w14:val="000000""#, "60000")),
        (black, no_line.to_string()),
        ("", no_line.to_string()),
        // Word's outlined presets.
        (white, format!("{line}{white_fill}")),
        (black, format!("{line}{none}")),
    ] {
        quiet(&word(&w14_run(color, &effects), "", ""));
    }
    hidden(
        &word(&w14_run(white, &format!("{no_line}{white_fill}")), "", ""),
        LIKE_BG,
    );
}

#[test]
fn pptx_highlighted_text_is_compared_with_its_highlight() {
    let parts = theme(BG1);
    let what = "text coloured like its highlight";
    // PowerPoint writes the highlight after the fill of the letters.
    let run = |fill: &str, color: &str| {
        format!("{fill}<a:highlight><a:srgbClr val=\"{color}\"/></a:highlight>")
    };
    let dark = srgb("203864");
    let black = scheme("tx1", "");
    for (under, rpr) in [
        ("", run(WHITE, "000000")),
        (WHITE, run(WHITE, "203864")),
        (dark.as_str(), run(&black, "FFFF00")),
        (dark.as_str(), run(&dark, "FFFF00")),
        ("<a:blipFill/>", run(&black, "FFFF00")),
        ("", run("", "FFFFFF")),
    ] {
        quiet(&deck(&tree(&text_shape(under, &rpr, "words")), &parts));
        let t = table("", "", &[vec![cell(&rpr, "words", under)]]);
        quiet(&table_deck(&t, ""));
    }
    for (under, rpr) in [
        ("", run(WHITE, "FFFFFF")),
        (dark.as_str(), run(WHITE, "FFFFFF")),
        ("<a:blipFill/>", run(&black, "000000")),
    ] {
        hidden(
            &deck(&tree(&text_shape(under, &rpr, "words")), &parts),
            what,
        );
        let t = table("", "", &[vec![cell(&rpr, "words", under)]]);
        hidden(&table_deck(&t, ""), what);
    }
    // A highlight that is not there leaves what is under it.
    let gone = format!(
        "{WHITE}<a:highlight><a:srgbClr val=\"000000\"><a:alpha val=\"0\"/></a:srgbClr></a:highlight>"
    );
    hidden(
        &deck(&tree(&text_shape("", &gone, "words")), &parts),
        "text coloured like the slide background",
    );
}

/// A cell that is part of a merged one is not shown; PowerPoint leaves it
/// empty when it merges.
#[test]
fn pptx_text_in_merged_away_cells_is_hidden() {
    let with = |attrs: &str, c: String| c.replacen("<a:tc>", &format!("<a:tc {attrs}>"), 1);
    let black = srgb("000000");
    let head = with(r#"gridSpan="2""#, cell(WHITE, "header", &srgb("203864")));
    let deck = |gone: &str| {
        let rows = [
            vec![head.clone(), gone.to_string()],
            vec![cell(&black, "a", ""), cell(&black, "b", "")],
        ];
        table_deck(&table("", STYLE_ID, &rows), "")
    };
    for attrs in [
        r#"hMerge="1""#,
        r#"vMerge="true""#,
        r#"hMerge="1" vMerge="1""#,
    ] {
        // The colour does not matter, nor whether one is given.
        for rpr in ["", black.as_str()] {
            let r = deck(&with(attrs, cell(rpr, "unseen", "")));
            assert!(fwd(&r).contains("unseen"));
            hidden(&r, "text in a merged table cell that is not shown: 6 chars");
        }
        quiet(&deck(&with(attrs, cell("", "", ""))));
        quiet(&deck(&with(attrs, cell("", " ", ""))));
    }
    quiet(&deck(&with(r#"hMerge="0""#, cell("", "shown", ""))));
}

/// Paragraph and character styles that shade: `Dark` (and `Child`, based
/// on it) the paragraph, `Mark` the run.
const SHADED_STYLES: &str = r#"<w:style w:type="paragraph" w:styleId="Dark"><w:pPr><w:shd w:val="clear" w:color="auto" w:fill="203864"/></w:pPr></w:style><w:style w:type="paragraph" w:styleId="Child"><w:basedOn w:val="Dark"/></w:style><w:style w:type="character" w:styleId="Mark"><w:rPr><w:shd w:val="clear" w:color="auto" w:fill="203864"/></w:rPr></w:style><w:style w:type="character" w:styleId="MarkChild"><w:basedOn w:val="Mark"/></w:style>"#;

/// A paragraph with paragraph properties `ppr` and a run with `rpr`.
fn word_para(ppr: &str, rpr: &str) -> String {
    format!("<w:p><w:pPr>{ppr}</w:pPr><w:r><w:rPr>{rpr}</w:rPr><w:t>words</w:t></w:r></w:p>")
}

#[test]
fn docx_shading_from_styles_and_solid_patterns_is_read() {
    let white = r#"<w:color w:val="FFFFFF"/>"#;
    let dark = r#"<w:color w:val="203864"/>"#;
    let style = |id: &str| format!(r#"<w:pStyle w:val="{id}"/>"#);
    let mark = |id: &str| format!(r#"<w:rStyle w:val="{id}"/>"#);
    let solid = |color: &str| format!(r#"<w:shd w:val="solid" {color} w:fill="FFFFFF"/>"#);
    let blue = solid(r#"w:color="203864""#);
    let theme = solid(r#"w:color="203864" w:themeColor="accent1" w:themeShade="80""#);
    let black = solid(r#"w:color="auto""#);
    let same = |ppr: &str, rpr: &str| {
        // White is readable on it, its own colour is not.
        quiet(&word(
            &word_para(ppr, &format!("{rpr}{white}")),
            SHADED_STYLES,
            "",
        ));
        let r = word(&word_para(ppr, &format!("{rpr}{dark}")), SHADED_STYLES, "");
        hidden(&r, LIKE_BG);
    };
    same(&style("Dark"), "");
    same(&style("Child"), "");
    same("", &mark("Mark"));
    same("", &mark("MarkChild"));
    same(&blue, "");
    same(&theme, "");
    same("", &blue);
    quiet(&word(&word_para(&black, white), "", ""));
    let cell = |shd: &str, rpr: &str| {
        format!(
            "<w:tbl><w:tr><w:tc><w:tcPr>{shd}</w:tcPr>{}</w:tc></w:tr></w:tbl>",
            word_para("", rpr)
        )
    };
    quiet(&word(&cell(&blue, white), "", ""));
    hidden(&word(&cell(&blue, dark), "", ""), LIKE_BG);
    // Other patterns mix two colours.
    let pattern = r#"<w:shd w:val="pct50" w:color="203864" w:fill="FFFFFF"/>"#;
    for rpr in [white, dark] {
        quiet(&word(&word_para(pattern, rpr), "", ""));
        quiet(&word(&cell(pattern, rpr), "", ""));
    }
    // Shading taken away again by the paragraph, and a highlight over it.
    let none = r#"<w:shd w:val="clear" w:color="auto" w:fill="auto"/>"#;
    hidden(
        &word(
            &word_para(&format!("{}{none}", style("Dark")), white),
            SHADED_STYLES,
            "",
        ),
        LIKE_BG,
    );
    let light = r#"<w:highlight w:val="white"/>"#;
    hidden(
        &word(
            &word_para(&style("Dark"), &format!("{white}{light}")),
            SHADED_STYLES,
            "",
        ),
        LIKE_BG,
    );
}

/// The default paragraph style applies to paragraphs that name none.
#[test]
fn docx_default_paragraph_style_applies() {
    let normal = |props: &str| {
        format!(r#"<w:style w:type="paragraph" w:default="1" w:styleId="Normal">{props}</w:style>"#)
    };
    let dark = normal(r#"<w:pPr><w:shd w:val="clear" w:fill="203864"/></w:pPr>"#);
    let white = r#"<w:color w:val="FFFFFF"/>"#;
    quiet(&word(&word_para("", white), &dark, ""));
    hidden(
        &word(
            &word_para("", ""),
            &normal(&format!("<w:rPr>{white}</w:rPr>")),
            "",
        ),
        LIKE_BG,
    );
    let black = normal(r#"<w:rPr><w:color w:val="333333"/><w:sz w:val="20"/></w:rPr>"#);
    quiet(&word(&word_para("", ""), &black, ""));
}

/// Formatting kept by change tracking, and that of the paragraph mark, is
/// not the formatting of the text.
#[test]
fn docx_previous_and_paragraph_mark_formatting_is_ignored() {
    let white = r#"<w:color w:val="FFFFFF"/>"#;
    let black = r#"<w:color w:val="000000"/>"#;
    let changed = |now: &str, was: &str| {
        format!(r#"{now}<w:rPrChange w:id="1" w:author="A"><w:rPr>{was}</w:rPr></w:rPrChange>"#)
    };
    hidden(
        &word(&word_para("", &changed(white, black)), "", ""),
        LIKE_BG,
    );
    quiet(&word(&word_para("", &changed(black, white)), "", ""));
    let dark = r#"<w:shd w:val="clear" w:fill="203864"/>"#;
    let was = format!(r#"<w:pPrChange w:id="2" w:author="A"><w:pPr>{dark}</w:pPr></w:pPrChange>"#);
    hidden(&word(&word_para(&was, white), "", ""), LIKE_BG);
    let mark = format!("<w:rPr>{dark}</w:rPr>");
    hidden(&word(&word_para(&mark, white), "", ""), LIKE_BG);
}

/// A colour or fill stored next to a theme colour it contradicts: a
/// reader that does not apply themes shows the stored one, so text hidden
/// only there is Medium.
#[test]
fn docx_stored_colours_that_contradict_the_theme_are_signalled() {
    let medium = |r: &crate::Inspected, n: usize| {
        let s = signal(r, "doc.hidden_text").map(|s| &s.detail);
        assert!(s.is_none(), "{s:?}");
        let d = signal(r, "doc.hidden_content").map(|s| s.detail.clone());
        let want = format!(
            "text coloured like its background by its stored colours, not by the theme: {n} chars"
        );
        assert!(d.as_ref().is_some_and(|d| d.contains(&want)), "{d:?}");
    };
    // Black by the theme, white as stored.
    let white = r#"w:val="FFFFFF" w:themeColor="text1""#;
    medium(&word(&word_run(white, "words"), "", ""), 5);
    // From a style.
    let style = format!(
        r#"<w:style w:type="character" w:styleId="C"><w:rPr><w:color {white}/></w:rPr></w:style>"#
    );
    let body = word_para("", r#"<w:rStyle w:val="C"/>"#);
    medium(&word(&body, &style, ""), 5);
    // White text on dark shading that is stored as white, or as none.
    for stored in ["FFFFFF", "auto"] {
        let shd = format!(
            r#"<w:shd w:val="clear" w:fill="{stored}" w:themeFill="accent1" w:themeFillShade="80"/>"#
        );
        let run = r#"<w:color w:val="FFFFFF" w:themeColor="background1"/>"#;
        medium(&word(&word_para(&shd, run), "", ""), 5);
        let table = word_table("", "", &[(r#"w:val="FFFFFF""#, &shd)]);
        medium(&word(&table, "", ""), 5);
    }
    // The same through a table style, in the last row only.
    let styles = word_table_styles().replace(r#"w:fill="4472C4""#, r#"w:fill="FFFFFF""#);
    let rows = [
        (r#"w:val="000000""#, ""),
        (r#"w:val="000000""#, ""),
        (r#"w:val="FFFFFF""#, ""),
    ];
    medium(
        &word(&word_table("Grid4", LOOK_TOTAL, &rows), &styles, ""),
        5,
    );
    // Letters black by their text effect, white as stored.
    let black = w14_fill(r#"srgbClr w14:val="000000""#, "0");
    medium(
        &word(&w14_run(r#"<w:color w:val="FFFFFF"/>"#, &black), "", ""),
        11,
    );
    // Hidden by the theme: High, whatever is stored.
    let r = word(
        &word_run(r#"w:val="000000" w:themeColor="background1""#, "words"),
        "",
        "",
    );
    hidden(&r, LIKE_BG);
}

/// Stored values differ a little from the theme colour they stand for;
/// where that alone crosses the limit of what is close, nothing is said.
#[test]
fn docx_stored_colours_rounded_otherwise_are_not_signalled() {
    for color in [
        r#"w:val="2E74B5" w:themeColor="accent1" w:themeShade="BF""#,
        // The theme colour is just readable on white (DEDEDE is not).
        r#"w:val="E3E3E3" w:themeColor="background1" w:themeShade="DC""#,
        r#"w:themeColor="text1""#,
        r#"w:val="auto" w:themeColor="text1""#,
    ] {
        quiet(&word(&word_run(color, "words"), "", ""));
    }
    let shd = r#"<w:shd w:val="clear" w:themeFill="accent1"/>"#;
    quiet(&word(
        &word_para(shd, r#"<w:color w:val="FFFFFF"/>"#),
        "",
        "",
    ));
}

const WPS: &str = r#"xmlns:wps="http://schemas.microsoft.com/office/word/2010/wordprocessingShape" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main""#;
const VML: &str = r#"xmlns:v="urn:schemas-microsoft-com:vml""#;

/// A paragraph with a text box: shape properties, style, content.
fn text_box(sp_pr: &str, style: &str, content: &str) -> String {
    format!(
        "<w:p><w:r><w:drawing><wps:wsp {WPS}><wps:spPr>{sp_pr}</wps:spPr>{style}<wps:txbx><w:txbxContent>{content}</w:txbxContent></wps:txbx><wps:bodyPr/></wps:wsp></w:drawing></w:r></w:p>"
    )
}

/// The same as a VML shape with attributes `attrs`; `before` and `after`
/// stand around its text.
fn vml_box(attrs: &str, before: &str, content: &str, after: &str) -> String {
    format!(
        r##"<w:p><w:r><w:pict {VML}><v:shape type="#t" {attrs}>{before}<v:textbox><w:txbxContent>{content}</w:txbxContent></v:textbox>{after}</v:shape></w:pict></w:r></w:p>"##
    )
}

const LIKE_BOX: &str = "text coloured like its text box";
const OVER: &str =
    "text coloured like the page, in a text box without an opaque fill, over a picture or shape?";

fn may_be_hidden(r: &crate::Inspected, what: &str) {
    let s = signal(r, "doc.hidden_text").map(|s| &s.detail);
    assert!(s.is_none(), "{s:?}");
    let d = signal(r, "doc.hidden_content").map(|s| s.detail.clone());
    assert!(d.as_ref().is_some_and(|d| d.contains(what)), "{d:?}");
}

fn wps_style(idx: &str, color: &str) -> String {
    format!(
        r#"<wps:style><a:fillRef idx="{idx}"><a:schemeClr val="{color}"/></a:fillRef><a:fontRef idx="minor"><a:schemeClr val="lt1"/></a:fontRef></wps:style>"#
    )
}

#[test]
fn docx_text_boxes_are_compared_with_their_fill() {
    let white = word_run(r#"w:val="FFFFFF""#, "words");
    let dark = word_run(r#"w:val="203864""#, "words");
    let accent = r#"<a:solidFill><a:schemeClr val="accent1"><a:lumMod val="50000"/></a:schemeClr></a:solidFill>"#;
    // White is readable in these, dark blue is not.
    let navy = r##"<v:fill color="#203864"/>"##;
    for shape in [
        text_box(&srgb("203864"), "", "TEXT"),
        text_box(accent, "", "TEXT"),
        text_box(accent, &wps_style("1", "bg1"), "TEXT"),
        vml_box(r##"fillcolor="#203864""##, "", "TEXT", ""),
        vml_box(r##"fillcolor="#203864 [1604]" filled="t""##, "", "TEXT", ""),
        vml_box("", navy, "TEXT", ""),
        // The fill may follow the text.
        vml_box("", "", "TEXT", navy),
    ] {
        let b = |t: &str| shape.replace("TEXT", t);
        let r = word(&b(&white), "", "");
        assert!(fwd(&r).contains("words"));
        quiet(&r);
        hidden(&word(&b(&dark), "", ""), LIKE_BOX);
        // Shading inside the box lies over its fill.
        let mark = r#"<w:color w:val="FFFFFF"/><w:shd w:val="clear" w:fill="FFFFFF"/>"#;
        hidden(&word(&b(&word_para("", mark)), "", ""), LIKE_BG);
        let shaded = r#"<w:tcPr><w:shd w:val="clear" w:fill="FFFFFF"/></w:tcPr>"#;
        let table = format!("<w:tbl><w:tr><w:tc>{shaded}{dark}</w:tc></w:tr></w:tbl>");
        quiet(&word(&b(&table), "", ""));
    }
    quiet(&word(
        &vml_box(r#"fillcolor="navy""#, "", &white, ""),
        "",
        "",
    ));
    // A fill from the theme's styles only.
    let black = word_run(r#"w:val="000000""#, "words");
    let styled = |t: &str| text_box("", &wps_style("1", "dk1"), t);
    quiet(&word(&styled(&white), "", ""));
    hidden(&word(&styled(&black), "", ""), LIKE_BOX);
    // White boxes, the default of VML included.
    for b in [
        text_box(&srgb("FFFFFF"), "", &white),
        text_box(
            r#"<a:solidFill><a:schemeClr val="bg1"/></a:solidFill>"#,
            "",
            &white,
        ),
        vml_box("", "", &white, ""),
        vml_box(r#"fillcolor="window""#, "", &white, ""),
        vml_box(r#"fillcolor="white [3201]""#, "", &white, ""),
        vml_box(r##"fillcolor="#fff""##, "", &white, ""),
    ] {
        hidden(&word(&b, "", ""), LIKE_BOX);
    }
    // The fill a shape type gives its shapes.
    let typed = format!(
        r##"<w:p><w:r><w:pict {VML}><v:shapetype id="t" fillcolor="#203864"/></w:pict></w:r></w:p>{}"##,
        vml_box("", "", &white, "")
    );
    quiet(&word(&typed, "", ""));
}

#[test]
fn docx_text_boxes_without_a_known_fill() {
    let white = word_run(r#"w:val="FFFFFF""#, "words");
    let black = word_run(r#"w:val="000000""#, "words");
    // Fills that do not resolve are not compared.
    for b in [
        text_box(
            &gradient(&[
                r#"<a:srgbClr val="FFFFFF"/>"#,
                r#"<a:srgbClr val="203864"/>"#,
            ]),
            "",
            &white,
        ),
        text_box(r#"<a:blipFill/>"#, "", &white),
        text_box("", &wps_style("77", "bg1"), &white),
        vml_box(r#"fillcolor="fill darken(118)""#, "", &white, ""),
        vml_box("", r#"<v:fill type="frame"/>"#, &white, ""),
        vml_box("", "", &white, r#"<v:fill type="gradient"/>"#),
    ] {
        quiet(&word(&b, "", ""));
    }
    // Without a fill the page shows through, and what else is drawn.
    let clear = [
        text_box("<a:noFill/>", "", &white),
        text_box("", "", &white),
        text_box("<a:noFill/>", &wps_style("1", "dk1"), &white),
        vml_box(r#"filled="f""#, "", &white, ""),
        vml_box("", r#"<v:fill on="false"/>"#, &white, ""),
    ];
    let shape = text_box(&srgb("203864"), "", "");
    let picture = format!(
        r#"<w:p><w:r><w:pict {VML}><v:shape filled="f"><v:imagedata/></v:shape></w:pict></w:r></w:p>"#
    );
    for b in &clear {
        hidden(&word(b, "", ""), LIKE_BG);
        may_be_hidden(&word(&format!("{b}{shape}"), "", ""), OVER);
        may_be_hidden(&word(&format!("{picture}{b}"), "", ""), OVER);
        // In a shaded cell.
        let table = format!(
            r#"<w:tbl><w:tr><w:tc><w:tcPr><w:shd w:val="clear" w:fill="203864"/></w:tcPr>{b}</w:tc></w:tr></w:tbl>"#
        );
        may_be_hidden(&word(&table, "", ""), OVER);
        quiet(&word(&b.replace("FFFFFF", "000000"), "", ""));
    }
    // Translucent fills are blended with the page.
    let veil = |alpha: &str, t: &str| text_box(&translucent("000000", alpha), "", t);
    quiet(&word(&veil("70000", &white), "", ""));
    quiet(&word(&veil("5000", &black), "", ""));
    hidden(&word(&veil("5000", &white), "", ""), LIKE_BOX);
    may_be_hidden(
        &word(&format!("{shape}{}", veil("5000", &white)), "", ""),
        OVER,
    );
    let vml = |opacity: &str| {
        vml_box(
            r#"fillcolor="black""#,
            &format!(r#"<v:fill opacity="{opacity}"/>"#),
            &white,
            "",
        )
    };
    for faint in [".05", "3277f", "5%"] {
        hidden(&word(&vml(faint), "", ""), LIKE_BOX);
    }
    for dense in [".7", "45875f", "70%", "1"] {
        quiet(&word(&vml(dense), "", ""));
    }
}

/// A text box has paragraphs and tables of its own; those around it go on
/// after it.
#[test]
fn docx_text_boxes_do_not_change_the_text_around_them() {
    let white = r#"<w:color w:val="FFFFFF"/>"#;
    let dark = r#"<w:shd w:val="clear" w:fill="203864"/>"#;
    let boxed = text_box(&srgb("203864"), "", &word_para("", white));
    let boxed = boxed.trim_start_matches("<w:p>").trim_end_matches("</w:p>");
    let around = |ppr: &str| {
        format!("<w:p><w:pPr>{ppr}</w:pPr>{boxed}<w:r><w:rPr>{white}</w:rPr><w:t>after</w:t></w:r></w:p>")
    };
    quiet(&word(&around(dark), "", ""));
    quiet(&word(
        &around(r#"<w:pStyle w:val="Dark"/>"#),
        SHADED_STYLES,
        "",
    ));
    hidden(
        &word(&around(""), "", ""),
        "text coloured like its background: 5 chars",
    );
    let cell = |shd: &str| {
        format!(
            "<w:tbl><w:tr><w:tc><w:tcPr>{shd}</w:tcPr>{}</w:tc></w:tr></w:tbl>",
            around("")
        )
    };
    quiet(&word(&cell(dark), "", ""));
    hidden(
        &word(&cell(""), "", ""),
        "text coloured like its background: 5 chars",
    );
    // White in a white box, in a dark cell.
    let light = text_box(&srgb("FFFFFF"), "", &word_para("", white));
    let table = format!("<w:tbl><w:tr><w:tc><w:tcPr>{dark}</w:tcPr>{light}</w:tc></w:tr></w:tbl>");
    hidden(&word(&table, "", ""), LIKE_BOX);
    // Word writes each box twice: as a shape, and in VML for old readers.
    let both = |fill: &str, vml: &str, color: &str| {
        let t = word_run(&format!(r#"w:val="{color}""#), "words");
        format!(
            r#"<mc:AlternateContent xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006"><mc:Choice Requires="wps">{}</mc:Choice><mc:Fallback>{}</mc:Fallback></mc:AlternateContent>"#,
            text_box(fill, "", &t),
            vml_box(vml, "", &t, "")
        )
    };
    quiet(&word(
        &both(&srgb("203864"), r##"fillcolor="#203864""##, "FFFFFF"),
        "",
        "",
    ));
    hidden(
        &word(&both("<a:noFill/>", r#"filled="f""#, "FFFFFF"), "", ""),
        LIKE_BG,
    );
    let faint = translucent("000000", "5000");
    let vml = r#"fillcolor="black" opacity=".05""#;
    hidden(&word(&both(&faint, vml, "FFFFFF"), "", ""), LIKE_BOX);
}

/// Many text boxes, each with a styled table, and boxes within boxes.
#[test]
fn docx_many_text_boxes_are_bounded() {
    let table = word_table("Grid4", LOOK_TOTAL, &[(r#"w:val="000000""#, "")]);
    let boxed = text_box("", &wps_style("3", "bg1"), &table);
    let mut nested = word_run(r#"w:val="000000""#, "words");
    for _ in 0..8 {
        nested = text_box("", "", &nested);
    }
    for (content, n) in [(boxed, 8_000), (nested, 2_000)] {
        let body: String = noise(n)
            .map(|v| content.replacen("<w:p>", &format!(r#"<w:p n="{v:x}{v:x}">"#), 1))
            .collect();
        let t = std::time::Instant::now();
        let r = word(&body, &word_table_styles(), "");
        assert!(t.elapsed() < std::time::Duration::from_secs(20));
        quiet(&r);
    }
}

/// Every form a colour can be written in: the text has the colour of what
/// is under it whichever way each of the two is written.
#[test]
fn colours_by_preset_name_are_compared() {
    let parts = theme(BG1);
    let preset = |v: &str| format!(r#"<a:solidFill><a:prstClr val="{v}"/></a:solidFill>"#);
    for (text, fill) in [
        (preset("snow"), WHITE.to_string()),
        (preset("whiteSmoke"), preset("white")),
        (preset("dkBlue"), srgb("00008B")),
        (preset("darkBlue"), preset("navy")),
        (srgb("ADD8E6"), preset("ltBlue")),
        (preset("medAquamarine"), preset("mediumAquamarine")),
    ] {
        hidden(
            &deck(&tree(&text_shape(&fill, &text, "words")), &parts),
            "text coloured like its shape fill",
        );
    }
    hidden(
        &deck(&tree(&text_shape("", &preset("ivory"), "words")), &parts),
        "text coloured like the slide background",
    );
    for (text, fill) in [
        (preset("dkBlue"), WHITE.to_string()),
        (preset("ivory"), preset("dkBlue")),
        (preset("crimson"), preset("lightGray")),
        (preset("nosuch"), WHITE.to_string()),
    ] {
        quiet(&deck(&tree(&text_shape(&fill, &text, "words")), &parts));
    }
    // Word reads the names of HTML in its own attributes.
    for color in ["white", "Snow", "#FFFFFF", " ivory "] {
        hidden(
            &word(&word_run(&format!(r#"w:val="{color}""#), "words"), "", ""),
            LIKE_BG,
        );
    }
    for color in ["navy", "nosuch", "FFF"] {
        quiet(&word(
            &word_run(&format!(r#"w:val="{color}""#), "words"),
            "",
            "",
        ));
    }
    let shade = |fill: &str| format!(r#"<w:shd w:val="clear" w:fill="{fill}"/>"#);
    let white = r#"<w:color w:val="FFFFFF"/>"#;
    quiet(&word(&word_para(&shade("navy"), white), "", ""));
    hidden(
        &word(
            &word_para(&shade("navy"), r#"<w:color w:val="000080"/>"#),
            "",
            "",
        ),
        LIKE_BG,
    );
    quiet(&word(
        &vml_box(r#"fillcolor="indigo""#, "", &word_para("", white), ""),
        "",
        "",
    ));
}

/// An automatic colour in Word is black or white, whichever is readable,
/// and goes before the colour of a style.
#[test]
fn docx_automatic_colour_overrides_the_colour_of_a_style() {
    let style = r#"<w:style w:type="paragraph" w:styleId="White"><w:rPr><w:color w:val="FFFFFF"/></w:rPr></w:style>"#;
    let in_style = |rpr: &str| word(&word_para(r#"<w:pStyle w:val="White"/>"#, rpr), style, "");
    hidden(&in_style(""), LIKE_BG);
    // Word ignores a value it does not know.
    hidden(&in_style(r#"<w:color w:val="nosuch"/>"#), LIKE_BG);
    for auto in ["auto", "AUTO"] {
        quiet(&in_style(&format!(r#"<w:color w:val="{auto}"/>"#)));
    }
}

#[test]
fn pptx_all_colour_transforms_are_compared() {
    let parts = theme(BG1);
    for (fill, rpr) in [
        // Nearly white, and white by way of another colour.
        (scheme("bg1", r#"<a:gamma/>"#), WHITE.to_string()),
        (scheme("bg1", r#"<a:invGamma/>"#), WHITE.to_string()),
        (
            scheme("bg1", r#"<a:redMod val="90000"/>"#),
            WHITE.to_string(),
        ),
        (
            WHITE.to_string(),
            scheme("bg1", r#"<a:blueOff val="-5000"/>"#),
        ),
        (
            WHITE.to_string(),
            scheme(
                "tx1",
                r#"<a:red val="100000"/><a:green val="100000"/><a:blue val="100000"/>"#,
            ),
        ),
        (WHITE.to_string(), scheme("bg1", "<a:gray/>")),
        // Grey in the middle, inverted in linear light.
        (
            srgb("808080"),
            srgb("E5E5E5").replace("/></a:solid", "><a:inv/></a:srgbClr></a:solid"),
        ),
        (scheme("accent1", "<a:gray/>"), srgb("707070")),
        // The system's colour, not the one stored by another system.
        (
            WHITE.to_string(),
            r#"<a:solidFill><a:sysClr val="window" lastClr="000000"/></a:solidFill>"#.to_string(),
        ),
        // Saturation of a grey: close to white however it is read.
        (
            WHITE.to_string(),
            srgb("F8F8F8").replace(
                "/></a:solid",
                r#"><a:sat val="100000"/></a:srgbClr></a:solid"#,
            ),
        ),
    ] {
        hidden(
            &deck(&tree(&text_shape(&fill, &rpr, "same colour")), &parts),
            "text coloured like its shape fill",
        );
    }
    for (fill, rpr) in [
        (scheme("bg1", "<a:inv/>"), WHITE.to_string()),
        (WHITE.to_string(), scheme("accent1", "<a:gray/>")),
        (WHITE.to_string(), scheme("accent1", "<a:invGamma/>")),
        (
            WHITE.to_string(),
            scheme("bg1", r#"<a:red val="0"/><a:green val="0"/>"#),
        ),
        (
            WHITE.to_string(),
            r#"<a:solidFill><a:sysClr val="windowText" lastClr="FFFFFF"/></a:solidFill>"#
                .to_string(),
        ),
        // Hidden only as one of two applications draws it.
        (
            srgb("FF8080"),
            srgb("808080").replace(
                "/></a:solid",
                r#"><a:sat val="100000"/></a:srgbClr></a:solid"#,
            ),
        ),
    ] {
        quiet(&deck(&tree(&text_shape(&fill, &rpr, "readable")), &parts));
    }
}

/// Where the text of a slide may take its colour from.
#[derive(Default, Clone)]
struct Inherits {
    /// Shapes of the layout and the master.
    layout: String,
    master: String,
    /// Content of `p:txStyles` and of `p:defaultTextStyle`.
    styles: String,
    default: String,
}

impl Inherits {
    fn bytes(&self, shapes: &str, bg: &str) -> Vec<u8> {
        let mut parts = theme(bg);
        for (name, d) in &mut parts {
            match *name {
                "ppt/slideLayouts/slideLayout1.xml" => {
                    *d = d.replace("</p:spTree>", &format!("{}</p:spTree>", self.layout));
                }
                "ppt/slideMasters/slideMaster1.xml" => {
                    *d = d
                        .replace(
                            "<p:spTree/>",
                            &format!("<p:spTree>{}</p:spTree>", self.master),
                        )
                        .replace(
                            "</p:sldMaster>",
                            &format!("<p:txStyles>{}</p:txStyles></p:sldMaster>", self.styles),
                        );
                }
                _ => {}
            }
        }
        parts.push((
            "ppt/presentation.xml",
            format!(
                r#"<?xml version="1.0"?><p:presentation xmlns:p="{P_NS}" xmlns:a="{A_NS}" xmlns:r="{R_NS}"><p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst><p:sldSz cx="9144000" cy="6858000"/><p:defaultTextStyle>{}</p:defaultTextStyle></p:presentation>"#,
                self.default
            ),
        ));
        pptx(&tree(shapes), &[LAYOUT_REL], &parts)
    }

    fn deck(&self, shapes: &str) -> crate::Inspected {
        run(self.bytes(shapes, BG1), None)
    }
}

/// Level `n` of a list style with the letters `rpr`.
fn level(n: u32, rpr: &str) -> String {
    format!("<a:lvl{n}pPr><a:defRPr>{rpr}</a:defRPr></a:lvl{n}pPr>")
}

/// A shape with everything a colour can come from: `ph` (attributes of
/// `p:ph`, if any), fill, shape style, list style, paragraph properties.
fn plain_shape(ph: Option<&str>, fill: &str, style: &str, list: &str, ppr: &str) -> String {
    let ph = ph.map_or(String::new(), |p| format!("<p:ph {p}/>"));
    format!(
        r#"<p:sp><p:nvSpPr><p:cNvPr id="2" name="t"/><p:cNvSpPr/><p:nvPr>{ph}</p:nvPr></p:nvSpPr><p:spPr>{fill}</p:spPr>{style}<p:txBody><a:bodyPr/><a:lstStyle>{list}</a:lstStyle><a:p>{ppr}<a:r><a:rPr lang="en-US"/><a:t>words</a:t></a:r></a:p></p:txBody></p:sp>"#
    )
}

const LIKE_SLIDE: &str = "text coloured like the slide background";
const LIKE_FILL: &str = "text coloured like its shape fill";

/// Text without a colour of its own has the one it inherits, from any of
/// the places the format knows.
#[test]
fn pptx_inherited_text_colours_are_compared() {
    let title = r#"type="title""#;
    let body = r#"idx="1""#;
    let on_layout = |ph: &str, rpr: &str| plain_shape(Some(ph), "", "", &level(1, rpr), "");
    let cases: Vec<(&str, Inherits, String)> = vec![
        (
            "its own list style",
            Inherits::default(),
            plain_shape(None, "", "", &level(1, WHITE), ""),
        ),
        (
            "a level of it",
            Inherits::default(),
            plain_shape(
                None,
                "",
                "",
                &format!("{}{}", level(1, &srgb("000000")), level(3, WHITE)),
                r#"<a:pPr lvl="2"/>"#,
            ),
        ),
        (
            "the layout",
            Inherits {
                layout: on_layout(body, WHITE),
                ..Inherits::default()
            },
            plain_shape(Some(body), "", "", "", ""),
        ),
        (
            "the master",
            Inherits {
                layout: on_layout(title, ""),
                master: on_layout(title, WHITE),
                ..Inherits::default()
            },
            plain_shape(Some(title), "", "", "", ""),
        ),
        (
            "the master, for a body of the layout",
            Inherits {
                layout: on_layout(r#"type="subTitle" idx="1""#, ""),
                master: on_layout(r#"type="body" idx="1""#, WHITE),
                ..Inherits::default()
            },
            plain_shape(Some(body), "", "", "", ""),
        ),
        (
            "the title style",
            Inherits {
                styles: format!(
                    "<p:titleStyle>{}</p:titleStyle><p:bodyStyle>{}</p:bodyStyle>",
                    level(1, WHITE),
                    level(1, &srgb("000000"))
                ),
                ..Inherits::default()
            },
            plain_shape(Some(r#"type="ctrTitle""#), "", "", "", ""),
        ),
        (
            "the body style",
            Inherits {
                styles: format!("<p:bodyStyle>{}</p:bodyStyle>", level(2, WHITE)),
                ..Inherits::default()
            },
            plain_shape(Some(body), "", "", "", r#"<a:pPr lvl="1"/>"#),
        ),
        (
            "the default of the presentation",
            Inherits {
                styles: format!("<p:otherStyle>{}</p:otherStyle>", level(1, WHITE)),
                default: level(1, &scheme("bg1", "")),
                ..Inherits::default()
            },
            plain_shape(None, "", "", "", ""),
        ),
    ];
    for (what, from, shape) in &cases {
        let r = from.deck(shape);
        assert!(fwd(&r).contains("words"));
        let d = signal(&r, "doc.hidden_text").map(|s| &s.detail);
        assert!(d.is_some_and(|d| d.contains(LIKE_SLIDE)), "{what}: {d:?}");
        // The same on a dark background.
        quiet(&run(
            from.bytes(
                shape,
                r#"<p:bgRef idx="1001"><a:srgbClr val="203864"/></p:bgRef>"#,
            ),
            None,
        ));
    }
    let none = Inherits::default();
    // The font reference of a shape, on a fill of that colour.
    let style = |font: &str| {
        format!(
            r#"<p:style>{}<a:fontRef idx="minor"><a:schemeClr val="{font}"/></a:fontRef></p:style>"#,
            fill_ref("1", "accent1")
        )
    };
    hidden(
        &none.deck(&plain_shape(None, "", &style("accent1"), "", "")),
        LIKE_FILL,
    );
    hidden(
        &none.deck(&plain_shape(None, WHITE, &style("lt1"), "", "")),
        LIKE_FILL,
    );
    quiet(&none.deck(&plain_shape(None, "", &style("lt1"), "", "")));
    // The format's default: the first text colour of the theme.
    let black = scheme("tx1", "");
    hidden(
        &none.deck(&plain_shape(None, &black, "", "", "")),
        LIKE_FILL,
    );
    quiet(&none.deck(&plain_shape(None, WHITE, "", "", "")));
    quiet(&none.deck(&plain_shape(None, "", "", "", "")));
    // Fields and runs without properties inherit as well.
    let field = plain_shape(None, &black, "", "", "").replace(
        r#"<a:r><a:rPr lang="en-US"/><a:t>words</a:t></a:r>"#,
        r#"<a:fld type="slidenum"><a:t>7</a:t></a:fld>"#,
    );
    hidden(&none.deck(&field), LIKE_FILL);
}

/// A placeholder without a fill has that of the layout or master.
#[test]
fn pptx_inherited_placeholder_fills_are_compared() {
    let ph = r#"type="body" idx="4""#;
    let dark = srgb("203864");
    let of = |fill: &str, style: &str| Inherits {
        layout: plain_shape(Some(ph), fill, style, &level(1, WHITE), ""),
        ..Inherits::default()
    };
    let shape = |fill: &str| plain_shape(Some(ph), fill, "", "", "");
    let accent = format!("<p:style>{}</p:style>", fill_ref("1", "accent1"));
    quiet(&of(&dark, "").deck(&shape("")));
    quiet(&of("", &accent).deck(&shape("")));
    quiet(&of("<a:blipFill/>", "").deck(&shape("")));
    hidden(&of(WHITE, "").deck(&shape("")), LIKE_FILL);
    // Its own fill goes first.
    hidden(&of(&dark, "").deck(&shape(WHITE)), LIKE_FILL);
    quiet(&of(WHITE, "").deck(&shape(&dark)));
}

/// Where it is not certain which colour applies, it has to be hidden in
/// each of them.
#[test]
fn pptx_uncertain_inherited_colours_are_not_flagged() {
    let ph = r#"type="body" idx="4""#;
    let at = |rpr: &str| plain_shape(Some(ph), "", "", &level(1, rpr), "");
    let black = srgb("000000");
    let shape = plain_shape(Some(ph), "", "", "", "");
    // Two placeholders answer to the name.
    let two = Inherits {
        layout: format!("{}{}", at(WHITE), at(&black)),
        ..Inherits::default()
    };
    quiet(&two.deck(&shape));
    // Applications differ: default of the presentation, style of the
    // master.
    let differ = Inherits {
        styles: format!("<p:otherStyle>{}</p:otherStyle>", level(1, WHITE)),
        default: level(1, &black),
        ..Inherits::default()
    };
    quiet(&differ.deck(&plain_shape(None, "", "", "", "")));
    // The entry for all levels; properties kept in the paragraph.
    let all = format!("<a:defPPr><a:defRPr>{WHITE}</a:defRPr></a:defPPr>");
    quiet(&Inherits::default().deck(&plain_shape(None, "", "", &all, "")));
    let para = |rpr: &str| format!("<a:pPr><a:defRPr>{rpr}</a:defRPr></a:pPr>");
    quiet(&Inherits::default().deck(&plain_shape(None, "", "", "", &para(WHITE))));
    let white = level(1, WHITE);
    hidden(
        &Inherits::default().deck(&plain_shape(None, "", "", &white, &para(WHITE))),
        LIKE_SLIDE,
    );
    // A picture under inherited white text: Medium, as for a colour of
    // its own.
    let r = Inherits::default().deck(&format!("{PIC}{}", plain_shape(None, "", "", &white, "")));
    may_be_hidden(&r, LIKE_SLIDE);
    // An outline that is inherited is seen.
    let outlined = level(1, &format!("<a:ln>{black}</a:ln>{WHITE}"));
    quiet(&Inherits::default().deck(&plain_shape(None, "", "", &outlined, "")));
}

/// Links have the link colour of the theme, unless they keep their own.
#[test]
fn pptx_links_are_compared_by_the_link_colour() {
    let parts = || {
        let mut parts = theme(BG1);
        for (name, d) in &mut parts {
            if *name == "ppt/theme/theme1.xml" {
                *d = d.replace(
                    "</a:accent1>",
                    r#"</a:accent1><a:hlink><a:srgbClr val="0563C1"/></a:hlink>"#,
                );
            }
        }
        parts
    };
    let link = |fill: &str, rpr: &str, ext: &str| {
        let rpr = format!(r#"{rpr}<a:hlinkClick r:id="rIdL">{ext}</a:hlinkClick>"#);
        deck(&tree(&text_shape(fill, &rpr, "words")), &parts())
    };
    let keep = r#"<a:extLst><a:ext uri="x"><h:hlinkClr xmlns:h="http://schemas.microsoft.com/office/drawing/2018/hyperlinkcolor" val="tx"/></a:ext></a:extLst>"#;
    quiet(&link("", "", ""));
    quiet(&link("", WHITE, ""));
    hidden(&link("", WHITE, keep), LIKE_SLIDE);
    hidden(&link(&srgb("0563C1"), "", ""), LIKE_FILL);
    // Black text would be read on this, the link is not.
    quiet(&link(&srgb("0563C1"), WHITE, keep));
}

/// Text of a table has the colour of the table style.
#[test]
fn pptx_table_text_takes_the_colour_of_the_style() {
    let what = "text coloured like its table cell";
    let rows = |own: &str| {
        [
            vec![cell("", "head", own), cell("", "b", "")],
            vec![cell("", "c", ""), cell("", "d", "")],
        ]
    };
    // White in the header, black elsewhere.
    quiet(&table_deck(&table(FLAGS, STYLE_ID, &rows("")), ""));
    hidden(&table_deck(&table(FLAGS, STYLE_ID, &rows(WHITE)), ""), what);
    quiet(&table_deck(
        &table(FLAGS, STYLE_ID, &rows(&srgb("000000"))),
        "",
    ));
    hidden(
        &table_deck(&table("", STYLE_ID, &rows(&srgb("000000"))), ""),
        what,
    );
    quiet(&table_deck(&table("", STYLE_ID, &rows(WHITE)), ""));
    // Without a style: the default of the presentation.
    hidden(
        &table_deck(&table("", "", &rows(&srgb("000000"))), ""),
        what,
    );
    quiet(&table_deck(&table("", "", &rows(WHITE)), ""));
    // A list style of the cell goes before it.
    let listed = |rpr: &str, own: &str| {
        let c = cell("", "words", own).replace(
            "<a:bodyPr/>",
            &format!("<a:bodyPr/><a:lstStyle>{}</a:lstStyle>", level(1, rpr)),
        );
        table_deck(&table("", STYLE_ID, &[vec![c]]), "")
    };
    hidden(&listed(WHITE, WHITE), what);
    quiet(&listed(WHITE, &srgb("000000")));
    // A style that is not in the file says nothing.
    let other = "{11111111-2222-3333-4444-555555555555}";
    quiet(&table_deck(
        &table(FLAGS, other, &rows(&srgb("000000"))),
        "",
    ));
}

/// The font reference of a Word shape colours text that has no colour from
/// a run or a style; an automatic colour is one.
#[test]
fn docx_text_boxes_colour_their_text() {
    let style = |font: &str| {
        format!(
            r#"<wps:style><a:fillRef idx="1"><a:schemeClr val="accent1"/></a:fillRef><a:fontRef idx="minor"><a:schemeClr val="{font}"/></a:fontRef></wps:style>"#
        )
    };
    let plain = word_para("", "");
    quiet(&word(&text_box("", &style("lt1"), &plain), "", ""));
    hidden(
        &word(&text_box(WHITE, &style("lt1"), &plain), "", ""),
        LIKE_BOX,
    );
    hidden(
        &word(&text_box("", &style("accent1"), &plain), "", ""),
        LIKE_BOX,
    );
    hidden(
        &word(&text_box("<a:noFill/>", &style("lt1"), &plain), "", ""),
        LIKE_BG,
    );
    for color in [r#"<w:color w:val="auto"/>"#, r#"<w:color w:val="000000"/>"#] {
        let t = word_para("", color);
        quiet(&word(&text_box(WHITE, &style("lt1"), &t), "", ""));
    }
    let styles = r#"<w:docDefaults><w:rPrDefault><w:rPr><w:color w:val="333333"/></w:rPr></w:rPrDefault></w:docDefaults>"#;
    quiet(&word(&text_box(WHITE, &style("lt1"), &plain), styles, ""));
    // Outside of the box nothing has its colour.
    quiet(&word(
        &format!("{}{plain}", text_box("", &style("lt1"), &plain)),
        "",
        "",
    ));
}

/// A shadow or glow may show letters that have the colour of what is under
/// them: Medium, unless it has that colour too.
#[test]
fn text_seen_by_its_shadow_only_may_be_hidden() {
    let what = "text seen only by its shadow or glow";
    let effects = |kind: &str, color: &str| {
        let size = if kind == "glow" { "rad" } else { "blurRad" };
        format!("<a:effectLst><a:{kind} {size}=\"50800\">{color}</a:{kind}></a:effectLst>")
    };
    let black = r#"<a:srgbClr val="000000"/>"#;
    let white = r#"<a:srgbClr val="FFFFFF"/>"#;
    let faint = r#"<a:srgbClr val="000000"><a:alpha val="5000"/></a:srgbClr>"#;
    let none = Inherits::default();
    let t = |fill: &str, rpr: &str| none.deck(&text_shape(fill, rpr, "words"));
    for kind in ["outerShdw", "innerShdw", "glow"] {
        let seen = format!("{WHITE}{}", effects(kind, black));
        may_be_hidden(&t("", &seen), what);
        may_be_hidden(&t(WHITE, &seen), what);
        let cell = table("", "", &[vec![cell(&seen, "words", WHITE)]]);
        may_be_hidden(&table_deck(&cell, ""), what);
        for same in [white, faint] {
            hidden(
                &t("", &format!("{WHITE}{}", effects(kind, same))),
                LIKE_SLIDE,
            );
        }
    }
    // One that is behind the letters, or far from them, shows nothing.
    for size in ["0", "90000000"] {
        let nothing = effects("outerShdw", black).replace("50800", size);
        hidden(&t("", &format!("{WHITE}{nothing}")), LIKE_SLIDE);
    }
    // Nor does one that is blurred by more than the widest glow Office
    // offers (18 pt): it leaves a haze, not the shapes of the letters.
    for kind in ["outerShdw", "innerShdw", "glow"] {
        let widest = effects(kind, black).replace("50800", "228600");
        may_be_hidden(&t("", &format!("{WHITE}{widest}")), what);
        let haze = effects(kind, black).replace("50800", "300000");
        hidden(&t("", &format!("{WHITE}{haze}")), LIKE_SLIDE);
    }
    // A shadow that is not blurred shows the letters beside them, up to a
    // hundred points away.
    let beside = |dist: &str| {
        let shadow = format!(
            "<a:effectLst><a:outerShdw dist=\"{dist}\">{black}</a:outerShdw></a:effectLst>"
        );
        t("", &format!("{WHITE}{shadow}"))
    };
    may_be_hidden(&beside("38100"), what);
    may_be_hidden(&beside("1270000"), what);
    hidden(&beside("1300000"), LIKE_SLIDE);
    // That of a shape without a fill, and one that is inherited.
    let shadow = effects("outerShdw", black);
    may_be_hidden(&t(&format!("<a:noFill/>{shadow}"), WHITE), what);
    hidden(&t(&format!("{WHITE}{shadow}"), WHITE), LIKE_FILL);
    let list = level(1, &format!("{WHITE}{shadow}"));
    may_be_hidden(&none.deck(&plain_shape(None, "", "", &list, "")), what);
    // Word.
    let w14 = |kind: &str, color: &str, transparency: &str| {
        let shadow = format!(
            r#"<w14:{kind} w14:blurRad="50800" w14:rad="50800"><w14:srgbClr w14:val="{color}"><w14:alpha w14:val="{transparency}"/></w14:srgbClr></w14:{kind}>"#
        );
        word(&w14_run(r#"<w:color w:val="FFFFFF"/>"#, &shadow), "", "")
    };
    for kind in ["shadow", "glow"] {
        may_be_hidden(&w14(kind, "000000", "60000"), what);
        hidden(&w14(kind, "000000", "100000"), LIKE_BG);
        hidden(&w14(kind, "FFFFFF", "0"), LIKE_BG);
        // Behind the letters, or a haze.
        for size in ["0", "300000"] {
            let shadow = format!(
                r#"<w14:{kind} w14:blurRad="{size}" w14:rad="{size}"><w14:srgbClr w14:val="000000"/></w14:{kind}>"#
            );
            let unseen = w14_run(r#"<w:color w:val="FFFFFF"/>"#, &shadow);
            hidden(&word(&unseen, "", ""), LIKE_BG);
        }
    }
}

/// The glossary of a Word document holds building blocks: read with its own
/// styles, and the page they are put on is not known.
#[test]
fn docx_building_blocks_are_not_compared_with_the_page() {
    let style = |color: &str| {
        format!(
            r#"<?xml version="1.0"?><w:styles xmlns:w="{W_NS}"><w:style w:type="paragraph" w:styleId="P"><w:rPr><w:color w:val="{color}"/></w:rPr></w:style></w:styles>"#
        )
    };
    let glossary = |body: &str, own: &str| {
        let part = format!(
            r#"<?xml version="1.0"?><w:glossaryDocument xmlns:w="{W_NS}"><w:docParts><w:docPart><w:docPartBody>{body}</w:docPartBody></w:docPart></w:docParts></w:glossaryDocument>"#
        );
        let parts = [
            ("word/styles.xml", style("FFFFFF")),
            ("word/glossary/document.xml", part),
            ("word/glossary/styles.xml", style(own)),
            (
                "word/glossary/_rels/document.xml.rels",
                rels(&[("rId1", "styles", "styles.xml", false)]),
            ),
        ];
        let doc_rels = [
            ("rId1", "styles", "styles.xml", false),
            ("rId2", "glossaryDocument", "glossary/document.xml", false),
        ];
        run(docx(&w_p("body"), &parts, &doc_rels), None)
    };
    let para = |shd: &str| {
        format!(
            r#"<w:p><w:pPr><w:pStyle w:val="P"/>{shd}</w:pPr><w:r><w:t>words</w:t></w:r></w:p>"#
        )
    };
    let r = glossary(&para(""), "FFFFFF");
    assert!(fwd(&r).contains("words"));
    may_be_hidden(&r, "building block");
    quiet(&glossary(&para(""), "404040"));
    // Shading of its own goes with it.
    let shd = r#"<w:shd w:val="clear" w:fill="404040"/>"#;
    hidden(&glossary(&para(shd), "404040"), LIKE_BG);
    quiet(&glossary(&para(shd), "FFFFFF"));
}

/// Text in a Word table takes the colour its table style gives it, before
/// the one of the document defaults.
#[test]
fn docx_table_text_takes_the_colour_of_the_style() {
    // `first` and `whole`: text colour and shading of the first row and of
    // the table.
    let styles = |default: &str, first: [&str; 2], whole: [&str; 2]| {
        let rpr = |c: &str| match c {
            "" => String::new(),
            c => format!(r#"<w:rPr><w:color w:val="{c}"/></w:rPr>"#),
        };
        let part = |[text, fill]: [&str; 2]| {
            format!(
                r#"{}<w:tcPr><w:shd w:val="clear" w:fill="{fill}"/></w:tcPr>"#,
                rpr(text)
            )
        };
        format!(
            r#"<w:docDefaults><w:rPrDefault>{}</w:rPrDefault></w:docDefaults><w:style w:type="paragraph" w:styleId="Red">{}</w:style><w:style w:type="table" w:styleId="T">{}<w:tblStylePr w:type="firstRow">{}</w:tblStylePr></w:style><w:style w:type="table" w:styleId="Child"><w:basedOn w:val="T"/></w:style>"#,
            rpr(default),
            rpr("C00000"),
            part(whole),
            part(first),
        )
    };
    let table = |style: &str, para: &str| {
        let row = format!(
            r#"<w:tr><w:tc><w:p><w:pPr>{para}</w:pPr><w:r><w:t>words</w:t></w:r></w:p></w:tc></w:tr>"#
        );
        format!(
            r#"<w:tbl><w:tblPr><w:tblStyle w:val="{style}"/>{LOOK}</w:tblPr><w:tblGrid><w:gridCol w:w="100"/></w:tblGrid>{row}{row}{row}</w:tbl>"#
        )
    };
    let dark = "1F2933";
    for style in ["T", "Child"] {
        // A dark header with white text, in a document with dark text.
        let usual = styles(dark, ["FFFFFF", "1B365D"], ["", "auto"]);
        quiet(&word(&table(style, ""), &usual, ""));
        // Text in the colour of the header, or of the page.
        let same = styles(dark, ["1B365D", "1B365D"], ["", "auto"]);
        hidden(
            &word(&table(style, ""), &same, ""),
            "its background: 5 chars",
        );
        let page = styles(dark, ["FFFFFF", "1B365D"], ["FFFFFF", "auto"]);
        hidden(
            &word(&table(style, ""), &page, ""),
            "its background: 10 chars",
        );
        // A paragraph style goes before the table style.
        let red = r#"<w:pStyle w:val="Red"/>"#;
        quiet(&word(&table(style, red), &same, ""));
        // Automatic text stands out from any shading, the defaults' do not
        // count.
        let auto = styles(dark, ["auto", dark], ["", "auto"]);
        quiet(&word(&table(style, ""), &auto, ""));
        let none = styles(dark, ["", dark], ["", "auto"]);
        hidden(
            &word(&table(style, ""), &none, ""),
            "its background: 5 chars",
        );
    }
}

/// A group fill is the fill of the innermost group, which may itself be
/// that of the group around it.
#[test]
fn pptx_group_fills_are_compared() {
    const OF_GROUP: &str = "<a:grpFill/>";
    let group = |fill: &str, shapes: &str| {
        format!(
            r#"<p:grpSp><p:nvGrpSpPr><p:cNvPr id="9" name="g"/></p:nvGrpSpPr><p:grpSpPr><a:xfrm/>{fill}</p:grpSpPr>{shapes}</p:grpSp>"#
        )
    };
    let dark = srgb("1F3864");
    let at = |shapes: &str| deck(&tree(shapes), &theme(BG1));
    let white = text_shape(OF_GROUP, WHITE, "words");
    let black = text_shape(OF_GROUP, &srgb("101010"), "words");
    let same = scheme("accent1", "");
    let stops = [
        r#"<a:srgbClr val="FFFFFF"/>"#,
        r#"<a:srgbClr val="F2F2F2"/>"#,
    ];
    for (fill, text) in [
        (WHITE, &white),
        (&gradient(&stops), &white),
        (&same, &text_shape(OF_GROUP, &same, "words")),
    ] {
        hidden(&at(&group(fill, text)), LIKE_FILL);
        // The group takes the fill of the one around it.
        let inner = group(OF_GROUP, &group(OF_GROUP, text));
        hidden(&at(&group(fill, &inner)), LIKE_FILL);
        // Not of the one before it, or of the one it is not in.
        let other = group(&dark, "");
        hidden(&at(&group(fill, &format!("{other}{text}"))), LIKE_FILL);
    }
    // A group without a fill shows what is behind it.
    for none in ["", "<a:noFill/>"] {
        hidden(&at(&group(none, &white)), LIKE_SLIDE);
        hidden(&at(&group(&dark, &group(none, &white))), LIKE_SLIDE);
        quiet(&at(&group(none, &black)));
    }
    quiet(&at(&group(&dark, &white)));
    quiet(&at(&group(&dark, &group(OF_GROUP, &white))));
    quiet(&at(&group(WHITE, &group(&dark, &white))));
    quiet(&at(&group(WHITE, &black)));
    // The shape's own fill counts, not that of the group.
    let own = text_shape(&dark, WHITE, "words");
    quiet(&at(&group(WHITE, &own)));
    // A picture, and a group fill outside any group.
    quiet(&at(&group("<a:blipFill/>", &white)));
    quiet(&at(&white));
}

/// `a:pattFill` with pattern `prst` of `ink` on `paper`.
fn patterned(prst: &str, ink: &str, paper: &str) -> String {
    format!(
        r#"<a:pattFill prst="{prst}"><a:fgClr><a:srgbClr val="{ink}"/></a:fgClr><a:bgClr><a:srgbClr val="{paper}"/></a:bgClr></a:pattFill>"#
    )
}

/// A percentage pattern is seen as the mixture of its colours; text on any
/// other is hidden only if it is like both.
#[test]
fn pptx_pattern_fills_are_compared() {
    let at = |fill: &str, color: &str| {
        deck(&tree(&text_shape(fill, &srgb(color), "words")), &theme(BG1))
    };
    for (fill, color) in [
        (patterned("pct5", "000000", "FFFFFF"), "FFFFFF"),
        (patterned("pct50", "000000", "FFFFFF"), "808080"),
        (patterned("pct90", "FFFFFF", "000000"), "FFFFFF"),
        (patterned("pct75", "4472C4", "FFFFFF"), "7395D3"),
        (patterned("wdUpDiag", "F2F2F2", "FFFFFF"), "FFFFFF"),
        (patterned("dkHorz", "203864", "1F3763"), "203864"),
    ] {
        hidden(&at(&fill, color), LIKE_FILL);
    }
    for (fill, color) in [
        (patterned("pct50", "000000", "FFFFFF"), "FFFFFF"),
        (patterned("pct50", "000000", "FFFFFF"), "000000"),
        (patterned("pct5", "000000", "FFFFFF"), "000000"),
        (patterned("pct90", "203864", "FFFFFF"), "FFFFFF"),
        // Like one of the two colours only.
        (patterned("wdUpDiag", "000000", "FFFFFF"), "FFFFFF"),
        (patterned("wdUpDiag", "000000", "FFFFFF"), "000000"),
        (patterned("wdUpDiag", "000000", "FFFFFF"), "808080"),
    ] {
        quiet(&at(&fill, color));
    }
    // A colour that is translucent or not known.
    for paper in [
        r#"<a:srgbClr val="FFFFFF"><a:alpha val="50000"/></a:srgbClr>"#,
        r#"<a:schemeClr val="nosuch"/>"#,
    ] {
        let fill = patterned("pct5", "FFFFFF", "FFFFFF").replace(
            r#"<a:bgClr><a:srgbClr val="FFFFFF"/>"#,
            &format!("<a:bgClr>{paper}"),
        );
        quiet(&at(&fill, "FFFFFF"));
    }
    // As the fill of a cell, and of the letters.
    let light = patterned("pct10", "4472C4", "FFFFFF");
    let on = |fill: &str| table("", "", &[vec![cell(WHITE, "words", fill)]]);
    hidden(&table_deck(&on(&light), ""), "its table cell");
    quiet(&table_deck(
        &on(&patterned("pct80", "203864", "FFFFFF")),
        "",
    ));
    let letters = |fill: &str| deck(&tree(&text_shape("", fill, "words")), &theme(BG1));
    hidden(&letters(&light), LIKE_SLIDE);
    quiet(&letters(&patterned("wdUpDiag", "000000", "FFFFFF")));
}

#[test]
fn docx_group_fills_are_compared() {
    const WPG: &str =
        r#"xmlns:wpg="http://schemas.microsoft.com/office/word/2010/wordprocessingGroup""#;
    let shape = |color: &str| {
        let text = word_run(&format!(r#"w:val="{color}""#), "words");
        format!(
            "<wps:wsp {WPS}><wps:spPr><a:grpFill/></wps:spPr><wps:txbx><w:txbxContent>{text}</w:txbxContent></wps:txbx><wps:bodyPr/></wps:wsp>"
        )
    };
    let group = |name: &str, fill: &str, shapes: &str| {
        format!("<wpg:{name}><wpg:grpSpPr>{fill}</wpg:grpSpPr>{shapes}</wpg:{name}>")
    };
    let at = |group: &str| {
        let group = group.replacen("<wpg:wgp>", &format!("<wpg:wgp {WPG} {WPS}>"), 1);
        let body = format!("<w:p><w:r><w:drawing>{group}</w:drawing></w:r></w:p>");
        word(&body, "", "")
    };
    let (light, dark) = (srgb("F2F2F2"), srgb("1F3864"));
    let white = shape("FFFFFF");
    hidden(&at(&group("wgp", &light, &white)), LIKE_BOX);
    let nested = group("grpSp", "<a:grpFill/>", &white);
    hidden(&at(&group("wgp", &light, &nested)), LIKE_BOX);
    let pattern = patterned("pct10", "4472C4", "FFFFFF");
    hidden(&at(&group("wgp", &pattern, &white)), LIKE_BOX);
    // Without a fill it shows the page.
    hidden(&at(&group("wgp", "", &white)), LIKE_BG);
    quiet(&at(&group("wgp", &dark, &white)));
    quiet(&at(&group("wgp", &dark, &nested)));
    let inner = group("grpSp", &dark, &white);
    quiet(&at(&group("wgp", &light, &inner)));
    quiet(&at(&group("wgp", &light, &shape("101010"))));
    quiet(&at(&group("wgp", "<a:blipFill/>", &white)));
}

/// Shading patterns of Word: percentages mix the pattern colour with the
/// fill, stripes and hatches leave both to be seen.
#[test]
fn docx_shading_patterns_are_compared() {
    let shd = |val: &str, ink: &str, paper: &str| {
        format!(r#"<w:shd w:val="{val}" w:color="{ink}" w:fill="{paper}"/>"#)
    };
    let para = |shd: &str, color: &str| {
        format!(
            r#"<w:p><w:pPr>{shd}</w:pPr><w:r><w:rPr><w:color w:val="{color}"/></w:rPr><w:t>words</w:t></w:r></w:p>"#
        )
    };
    let run = |shd: &str, color: &str| {
        format!(
            r#"<w:p><w:r><w:rPr>{shd}<w:color w:val="{color}"/></w:rPr><w:t>words</w:t></w:r></w:p>"#
        )
    };
    let in_cell = |shd: &str, color: &str| {
        let text = run("", color);
        format!("<w:tbl><w:tr><w:tc><w:tcPr>{shd}</w:tcPr>{text}</w:tc></w:tr></w:tbl>")
    };
    let each = |shd: &str, color: &str| {
        [para(shd, color), run(shd, color), in_cell(shd, color)].map(|b| word(&b, "", ""))
    };
    for (pattern, color) in [
        (shd("pct5", "000000", "FFFFFF"), "FFFFFF"),
        (shd("pct25", "A02B93", "FFFFFF"), "E7CAE4"),
        (shd("pct50", "auto", "FFFFFF"), "808080"),
        (shd("pct62", "000000", "FFFFFF"), "606060"),
        (shd("pct95", "FFFFFF", "000000"), "FFFFFF"),
        (shd("diagStripe", "F2F2F2", "FFFFFF"), "FFFFFF"),
        (shd("thinHorzCross", "1F3763", "203864"), "203864"),
        // Without a fill the page shows between.
        (shd("pct5", "auto", "auto"), "FFFFFF"),
        (shd("pct50", "000000", "auto"), "808080"),
        (shd("diagStripe", "F2F2F2", "auto"), "FFFFFF"),
    ] {
        for r in each(&pattern, color) {
            hidden(&r, LIKE_BG);
        }
    }
    for (pattern, color) in [
        (shd("pct50", "000000", "FFFFFF"), "FFFFFF"),
        (shd("pct50", "000000", "FFFFFF"), "000000"),
        (shd("pct87", "203864", "FFFFFF"), "FFFFFF"),
        (shd("pct5", "000000", "FFFFFF"), "000000"),
        (shd("pct60", "auto", "auto"), "FFFFFF"),
        (shd("diagStripe", "000000", "FFFFFF"), "FFFFFF"),
        (shd("diagStripe", "000000", "auto"), "FFFFFF"),
        (shd("horzCross", "000000", "FFFFFF"), "000000"),
        // Not a pattern Word has.
        (shd("pct99", "FFFFFF", "FFFFFF"), "FFFFFF"),
        (shd("dots", "FFFFFF", "FFFFFF"), "FFFFFF"),
    ] {
        for r in each(&pattern, color) {
            quiet(&r);
        }
    }
    // Over a dark fill it is not certain what is between: nothing, or
    // white.
    let over_dark = |color: &str| {
        let cell = shd("clear", "auto", "203864");
        let text = para(&shd("pct10", "000000", "auto"), color);
        let body =
            format!("<w:tbl><w:tr><w:tc><w:tcPr>{cell}</w:tcPr>{text}</w:tc></w:tr></w:tbl>");
        word(&body, "", "")
    };
    quiet(&over_dark("FFFFFF"));
    quiet(&over_dark("203864"));
}

/// Under a cell without a fill lies what the table or its style draws
/// there.
#[test]
fn pptx_table_backgrounds_are_compared() {
    let none = r#"<a:noFill/>"#;
    let at = |style: &str, background: &str, color: &str, own: &str| {
        let t = table("", STYLE_ID, &[vec![cell(color, "words", own)]]);
        let t = t.replace("<a:tableStyleId>", &format!("{style}<a:tableStyleId>"));
        table_deck(&t, &format!("<a:tblBg>{background}</a:tblBg>"))
    };
    let in_cell = "text coloured like its table cell";
    let dark = srgb("203864");
    let fill = |f: &str| format!("<a:fill>{f}</a:fill>");
    let themed = |idx: u32, color: &str| {
        format!(
            r#"<a:fillRef idx="{idx}"><a:schemeClr val="{color}"/></a:fillRef><a:effectRef idx="1"><a:schemeClr val="tx1"/></a:effectRef>"#
        )
    };
    hidden(&at("", &fill(&dark), &dark, none), in_cell);
    hidden(
        &at("", &themed(1, "accent1"), &scheme("accent1", ""), none),
        in_cell,
    );
    hidden(&at("", &themed(2, "accent1"), WHITE, none), in_cell);
    // A fill of the table itself.
    hidden(&at(&dark, "", &dark, none), in_cell);
    hidden(&at(&dark, &fill(WHITE), &dark, none), in_cell);
    // White text on a dark background, on a white slide.
    quiet(&at("", &fill(&dark), WHITE, none));
    quiet(&at("", &themed(1, "accent1"), WHITE, none));
    quiet(&at(&dark, "", WHITE, none));
    quiet(&at(&dark, &fill(WHITE), WHITE, none));
    // It is not seen under a cell with a fill: that of the style, or its
    // own.
    quiet(&at("", &fill(&dark), &dark, ""));
    quiet(&at("", &fill(&dark), &dark, WHITE));
    hidden(&at("", &fill(&dark), WHITE, WHITE), in_cell);
    // A picture, and effects alone.
    quiet(&at("", &themed(4, "accent1"), WHITE, none));
    let effect = r#"<a:effectRef idx="1"><a:schemeClr val="tx1"/></a:effectRef>"#;
    hidden(&at("", effect, WHITE, none), LIKE_SLIDE);
}

/// A table style may be written in the table itself.
#[test]
fn pptx_table_styles_in_the_table_are_read() {
    let style = |text: &str, fill: &str| {
        format!(
            r#"<a:tableStyle styleId="{STYLE_ID}" styleName="own"><a:wholeTbl><a:tcTxStyle>{text}</a:tcTxStyle><a:tcStyle><a:tcBdr/><a:fill>{fill}</a:fill></a:tcStyle></a:wholeTbl></a:tableStyle>"#
        )
    };
    let at = |style: &str, id: &str, color: &str| {
        let t = table("", id, &[vec![cell(color, "words", "")]]);
        let t = t.replacen("</a:tblPr>", &format!("{style}</a:tblPr>"), 1);
        assert!(t.contains("wholeTbl"));
        table_deck(&t, "")
    };
    let in_cell = "text coloured like its table cell";
    let (white, dark) = (
        r#"<a:srgbClr val="FFFFFF"/>"#,
        r#"<a:srgbClr val="203864"/>"#,
    );
    let on_dark = style(white, &srgb("203864"));
    hidden(&at(&on_dark, "", &srgb("203864")), in_cell);
    hidden(&at(&style(dark, &srgb("203864")), "", ""), in_cell);
    hidden(&at(&style(white, WHITE), "", ""), in_cell);
    quiet(&at(&on_dark, "", ""));
    quiet(&at(&on_dark, "", WHITE));
    quiet(&at(&style(dark, WHITE), "", ""));
    // With the id of another one it is not certain which is meant.
    quiet(&at(&style(white, WHITE), STYLE_ID, ""));
}

/// A large slide whose every colour goes the longest way.
#[test]
fn pptx_costly_inheritance_is_bounded() {
    // The most transforms a single colour may have, no two values alike.
    let long = |v: u64| {
        let ops: String = (0..32)
            .map(|i| {
                format!(
                    r#"<a:satMod val="{}"/><a:gamma/>"#,
                    99_000 + (v >> i) % 1_000
                )
            })
            .collect();
        scheme("accent1", &ops)
    };
    let t = std::time::Instant::now();
    let own: String = noise(5_000)
        .map(|v| text_shape("", &long(v), &format!("{v:x}")))
        .collect();
    deck(&tree(&own), &theme(BG1));
    // Nine levels in each of the parts text inherits from, many
    // placeholders to choose from, and only the last part has a colour.
    let levels = |rpr: &str| (1..=9).map(|n| level(n, rpr)).collect::<String>();
    let places = |name: &str| -> String {
        (0..1_000)
            .map(|i| {
                let ph = format!(r#"type="body" idx="{i}" n="{name}""#);
                plain_shape(Some(&ph), "", "", &levels(""), "")
            })
            .collect()
    };
    let deep = Inherits {
        layout: places("l"),
        master: places("m"),
        styles: format!("<p:bodyStyle>{}</p:bodyStyle>", levels("")),
        default: levels(&long(7)),
    };
    let shapes: String = noise(10_000)
        .map(|v| {
            let ph = format!(r#"type="body" idx="{}""#, v % 1_000);
            let shape = plain_shape(Some(&ph), "", "", &levels(""), r#"<a:pPr lvl="8"/>"#);
            shape.replace(">words<", &format!(">{v:x}<"))
        })
        .collect();
    deep.deck(&shapes);
    assert!(t.elapsed() < std::time::Duration::from_secs(60));
}

/// Groups nested as deep as a part may be, and many shapes in the
/// innermost.
#[test]
fn pptx_nested_groups_are_bounded() {
    let shapes: String = noise(10_000)
        .map(|v| text_shape("<a:grpFill/>", WHITE, &format!("{v:x}")))
        .collect();
    let open = "<p:grpSp><p:grpSpPr><a:grpFill/></p:grpSpPr>";
    let groups = |n: usize, fill: &str| {
        format!(
            "<p:grpSp><p:grpSpPr>{fill}</p:grpSpPr>{}{shapes}{}</p:grpSp>",
            open.repeat(n),
            "</p:grpSp>".repeat(n)
        )
    };
    let t = std::time::Instant::now();
    let parts = theme(BG1);
    quiet(&deck(&tree(&groups(200, &srgb("203864"))), &parts));
    hidden(&deck(&tree(&groups(200, WHITE)), &parts), LIKE_FILL);
    assert!(t.elapsed() < std::time::Duration::from_secs(60));
    // Deeper than that the part is refused, as before.
    let deep = pptx(&tree(&groups(300, WHITE)), &[LAYOUT_REL], &parts);
    let cfg = crate::document::DocumentConfig::default();
    assert!(run_cfg(deep, None, None, &cfg).is_err());
}

/// Tables within tables, all with a style that colours their text.
#[test]
fn docx_nested_tables_are_bounded() {
    let styles = r#"<w:style w:type="table" w:styleId="T"><w:rPr><w:color w:val="FFFFFF"/></w:rPr><w:tcPr><w:shd w:val="pct95" w:color="203864" w:fill="203864"/></w:tcPr></w:style>"#;
    let open =
        r#"<w:tbl><w:tblPr><w:tblStyle w:val="T"/><w:tblLook w:val="0420"/></w:tblPr><w:tr><w:tc>"#;
    let words: String = noise(20_000)
        .map(|v| format!("<w:p><w:r><w:t>{v:x}</w:t></w:r></w:p>"))
        .collect();
    let body = format!(
        "{}{words}{}",
        open.repeat(60),
        "</w:tc></w:tr></w:tbl>".repeat(60)
    );
    let t = std::time::Instant::now();
    quiet(&word(&body, styles, ""));
    assert!(t.elapsed() < std::time::Duration::from_secs(60));
}
