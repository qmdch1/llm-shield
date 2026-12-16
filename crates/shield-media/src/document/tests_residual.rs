//! Tests of the residual-risk round: content that is not read raises a
//! signal, and text locations the earlier audits listed as missing are
//! extracted.

use super::tests::docs::*;
use super::tests::{fwd, run, run_cfg, signal};
use super::DocumentConfig;
use crate::{MediaError, Severity};

/// The `doc.text_truncated` signal, which must say `what`.
fn not_read(r: &crate::Inspected, what: &str) {
    let s = signal(r, "doc.text_truncated")
        .unwrap_or_else(|| panic!("no doc.text_truncated; forwarded:\n{}", fwd(r)));
    assert_eq!(s.severity, Severity::Low);
    assert!(s.detail.contains(what), "{what:?} not in {:?}", s.detail);
}

fn no_signal(r: &crate::Inspected, id: &str) {
    assert!(
        signal(r, id).is_none(),
        "{id}: {:?}",
        signal(r, id).map(|s| &s.detail)
    );
}

/// A one-page PDF with `page_extra` in the page dictionary and `catalog`
/// extra entries; `objs` are added after the page objects.
fn pdf_with(page_extra: &str, catalog_extra: &str, objs: &[String]) -> Vec<u8> {
    pdf_objs(page_extra, catalog_extra, &|_| objs.to_vec())
}

/// Like [`pdf_with`]; `objs` gets the number of the first added object.
fn pdf_objs(page_extra: &str, catalog_extra: &str, objs: &dyn Fn(u32) -> Vec<String>) -> Vec<u8> {
    let mut p = Pdf::new();
    let _ = pdf_pages_with(
        &mut p,
        &[b"BT /F1 12 Tf 72 700 Td (Page body) Tj ET"],
        "",
        page_extra,
        "",
    );
    p.set(
        1,
        format!("<< /Type /Catalog /Pages 2 0 R {catalog_extra} >>"),
    );
    let first = p.reserve();
    for (k, o) in objs(first).into_iter().enumerate() {
        if k == 0 {
            p.set(first, o);
        } else {
            p.add(o);
        }
    }
    p.finish(1, None)
}

/// Raw object-stream object `num` holding `members` (`(number, body)`).
fn objstm(num: u32, members: &[(u32, &str)], filter: &str, n: usize) -> Vec<u8> {
    let mut header = String::new();
    let mut body = String::new();
    for (k, b) in members {
        header.push_str(&format!("{k} {} ", body.len()));
        body.push_str(b);
        body.push(' ');
    }
    let data = format!("{header}{body}");
    let mut out = format!("{num} 0 obj\n").into_bytes();
    out.extend_from_slice(&stream_body(
        &format!("/Type /ObjStm /N {n} /First {} {filter}", header.len()),
        data.as_bytes(),
    ));
    out.extend_from_slice(b"\nendobj\n");
    out
}

/// Inserts `extra` raw objects before the xref of `pdf` (the store scans
/// the whole file for objects).
fn with_raw(pdf: Vec<u8>, extra: &[u8]) -> Vec<u8> {
    let at = pdf.windows(6).position(|w| w == b"\nxref\n").expect("xref") + 1;
    let mut out = pdf[..at].to_vec();
    out.extend_from_slice(extra);
    // The xref offsets now point before the inserted bytes: the store
    // recovers by scanning (that is not what is tested here).
    out.extend_from_slice(&pdf[at..]);
    out
}

#[test]
fn pdf_object_stream_with_an_unknown_filter_is_signalled() {
    let pdf = pdf_with("", "", &[]);
    let stm = objstm(
        40,
        &[(41, "<< /Type /Annot /Subtype /Text /Contents (inside) >>")],
        "/Filter /UnknownDecode",
        1,
    );
    let r = run(with_raw(pdf, &stm), None);
    assert!(fwd(&r).contains("Page body"), "{}", fwd(&r));
    not_read(
        &r,
        "object stream obj 40: filter UnknownDecode: its 1 objects were not read",
    );
    // An ordinary PDF: no such signal.
    no_signal(&run(pdf_with("", "", &[]), None), "doc.text_truncated");
}

#[test]
fn damaged_pdf_object_stream_is_signalled() {
    let pdf = pdf_with("", "", &[]);
    // Declares 3 members, the header lists 1.
    let stm = objstm(40, &[(41, "<< /Contents (one) >>")], "", 3);
    let r = run(with_raw(pdf.clone(), &stm), None);
    not_read(&r, "damaged: 2 of its 3 objects were not read");
    // A complete one is read without a signal.
    let stm = objstm(40, &[(41, "<< /Contents (one) >>")], "", 1);
    no_signal(&run(with_raw(pdf, &stm), None), "doc.text_truncated");
}

#[test]
fn pdf_object_stream_over_the_stream_limit_is_refused() {
    let pdf = pdf_with("", "", &[]);
    let pad = " ".repeat(2 * 1024 * 1024);
    let members = format!("<< /Contents (x) >>{pad}");
    let mut header = "41 0 ".to_string();
    header.push_str(&" ".repeat(4));
    let data = format!("{header}{members}");
    let z = miniz_oxide::deflate::compress_to_vec_zlib(data.as_bytes(), 9);
    let mut stm = b"40 0 obj\n".to_vec();
    stm.extend_from_slice(&stream_body(
        &format!(
            "/Type /ObjStm /N 1 /First {} /Filter /FlateDecode",
            header.len()
        ),
        &z,
    ));
    stm.extend_from_slice(b"\nendobj\n");
    let cfg = DocumentConfig {
        max_stream_bytes: 1024 * 1024,
        ..DocumentConfig::default()
    };
    let r = run_cfg(with_raw(pdf.clone(), &stm), None, None, &cfg);
    assert!(
        matches!(r, Err(MediaError::TooLarge { .. })),
        "{:?}",
        r.map(|r| fwd(&r).to_string())
    );
    // Within the limit it is read.
    assert!(run_cfg(with_raw(pdf, &stm), None, None, &DocumentConfig::default()).is_ok());
}

/// A risk marker after more than 100 000 nodes of one object is found.
#[test]
fn pdf_structure_scan_reads_every_node() {
    let zeros = "0 ".repeat(150_000);
    let obj = format!("[ << /S /JavaScript /JS (app.alert(1)) >> {zeros}]");
    let r = run(pdf_with("", "", &[obj]), None);
    let s = signal(&r, "doc.pdf_javascript").expect("javascript");
    assert_eq!(s.severity, Severity::High);
}

#[test]
fn pdf_annotations_beyond_the_count_are_signalled() {
    let mut annots = String::from("/Annots [");
    for k in 0..10_001 {
        annots.push_str(&format!("<< /Subtype /Text /Contents (n{k}) >> "));
    }
    annots.push(']');
    let r = run(pdf_with(&annots, "", &[]), None);
    let f = fwd(&r);
    assert!(f.contains("n0") && f.contains("n9999"));
    not_read(&r, "page 1: 1 annotations beyond the first 10000 not read");
    // 10 000 annotations: all read, no signal.
    let mut annots = String::from("/Annots [");
    for k in 0..10_000 {
        annots.push_str(&format!("<< /Subtype /Text /Contents (n{k}) >> "));
    }
    annots.push(']');
    no_signal(&run(pdf_with(&annots, "", &[]), None), "doc.text_truncated");
}

#[test]
fn pdf_form_fields_beyond_the_count_or_depth_are_signalled() {
    // A field nested 40 deep, then a sibling: the sibling is read, the
    // deep part is signalled.
    let mut deep = String::from("<< /T (bottom) >>");
    for k in 0..40 {
        deep = format!("<< /T (level{k}) /Kids [{deep}] >>");
    }
    let fields = format!("/AcroForm << /Fields [{deep} << /T (sibling) /V (after) >>] >>");
    let r = run(pdf_with("", &fields, &[]), None);
    let f = fwd(&r);
    assert!(f.contains("sibling: after"), "{f}");
    assert!(f.contains("level39") && !f.contains("bottom"), "{f}");
    not_read(&r, "form fields nested deeper than 32 not read");
    // More than 50 000 field nodes.
    let mut list = String::new();
    for k in 0..50_001 {
        list.push_str(&format!("<< /T (f{k}) >>"));
    }
    let r = run(
        pdf_with("", &format!("/AcroForm << /Fields [{list}] >>"), &[]),
        None,
    );
    assert!(fwd(&r).contains("f49999"));
    not_read(&r, "form fields beyond the first 50000 not read");
    // More than 1000 options of one choice field.
    let opts: String = (0..1001).map(|k| format!("(o{k}) ")).collect();
    let r = run(
        pdf_with(
            "",
            &format!("/AcroForm << /Fields [<< /FT /Ch /T (pick) /Opt [{opts}] >>] >>"),
            &[],
        ),
        None,
    );
    assert!(fwd(&r).contains("o999"));
    not_read(
        &r,
        "1 choice options beyond the first 1000 of a field not read",
    );
    // An ordinary form: no signal.
    let r = run(
        pdf_with(
            "",
            "/AcroForm << /Fields [<< /T (name) /V (Kim) /Kids [<< /T (a) >>] >>] >>",
            &[],
        ),
        None,
    );
    assert!(fwd(&r).contains("name: Kim"));
    no_signal(&r, "doc.text_truncated");
}

#[test]
fn pdf_bookmarks_beyond_the_count_or_depth_are_signalled() {
    let n = 10_002u32;
    let chain = |base: u32| {
        let mut objs = vec![format!("<< /First {} 0 R >>", base + 1)];
        for k in 0..n {
            let next = if k + 1 < n {
                format!("/Next {} 0 R", base + 2 + k)
            } else {
                String::new()
            };
            objs.push(format!("<< /Title (b{k}) {next} >>"));
        }
        objs
    };
    // The catalog names the outline root by the first added number.
    let r = run(pdf_outlines(&chain), None);
    assert!(fwd(&r).contains("b9999"), "{}", &fwd(&r)[..300]);
    not_read(&r, "bookmarks beyond the first 10000 not read");
    // 40 levels deep, then a sibling of the top item; and a direct
    // (not indirect) item.
    let deep = |base: u32| {
        let mut objs = vec![format!("<< /First {} 0 R >>", base + 1)];
        for k in 0..40u32 {
            let next = if k == 0 {
                "/Next << /Title (direct sibling) >>".to_string()
            } else {
                String::new()
            };
            objs.push(format!(
                "<< /Title (d{k}) /First {} 0 R {next} >>",
                base + 2 + k
            ));
        }
        objs.push("<< /Title (bottom) >>".into());
        objs
    };
    let r = run(pdf_outlines(&deep), None);
    let f = fwd(&r);
    assert!(f.contains("direct sibling") && f.contains("d32"), "{f}");
    assert!(!f.contains("bottom"), "{f}");
    not_read(&r, "bookmarks nested deeper than 32 not read");
}

/// A PDF whose outline root is the first of `objs`.
fn pdf_outlines(objs: &dyn Fn(u32) -> Vec<String>) -> Vec<u8> {
    // The first added object's number is known only inside the builder:
    // build once to learn it, then name it in the catalog.
    let probe = std::cell::Cell::new(0);
    let _ = pdf_objs("", "", &|b| {
        probe.set(b);
        Vec::new()
    });
    let base = probe.get();
    pdf_objs("", &format!("/Outlines {base} 0 R"), objs)
}

/// HWPX BinData is classified by its content: a picture with another
/// extension is OCR'd, other data is signalled.
#[test]
fn hwpx_bindata_pictures_are_recognised_by_content() {
    let para =
        |t: &str| format!("<hp:p><hp:run charPrIDRef=\"0\"><hp:t>{t}</hp:t></hp:run></hp:p>");
    let pic = jpeg(64, 64);
    let r = run(
        super::tests::hwpx(
            &para("본문"),
            "",
            &[
                ("BinData/image1.dat", &pic[..]),
                ("BinData/blob.bin", b"\x00\x01\x02 not a picture at all"),
            ],
        ),
        None,
    );
    let f = fwd(&r);
    assert!(f.contains("OCR TEXT FROM IMAGE"), "{f}");
    let s = signal(&r, "doc.image_not_inspected").expect("blob signalled");
    assert_eq!(s.severity, Severity::Low);
    assert!(s.detail.contains("blob.bin"), "{}", s.detail);
    // A picture only: read (the document has no other text).
    let r = run(
        super::tests::hwpx("", "", &[("BinData/image1", &pic[..])]),
        None,
    );
    assert!(fwd(&r).contains("OCR TEXT FROM IMAGE"));
    // An ordinary HWPX with a named PNG/JPEG: unchanged, no signal.
    let r = run(
        super::tests::hwpx(&para("본문"), "", &[("BinData/image1.jpg", &pic[..])]),
        None,
    );
    assert!(fwd(&r).contains("OCR TEXT FROM IMAGE"));
    no_signal(&r, "doc.image_not_inspected");
}

/// An ODT package around `body` (inside `office:body`) with `extra` files.
fn odt(body: &str, extra: &[(&str, &[u8])]) -> Vec<u8> {
    let content = format!(
        r#"<?xml version="1.0"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:xlink="http://www.w3.org/1999/xlink"><office:body><office:text>{body}</office:text></office:body></office:document-content>"#
    );
    let mut files: Vec<(&str, &[u8])> = vec![
        ("mimetype", b"application/vnd.oasis.opendocument.text"),
        ("content.xml", content.as_bytes()),
    ];
    files.extend_from_slice(extra);
    zip(&files)
}

#[test]
fn odf_object_replacement_images_are_read() {
    let pic = jpeg(64, 64);
    let body = r#"<text:p>Chart below</text:p><text:p><draw:frame><draw:object xlink:href="./Object 1"/><draw:image xlink:href="./ObjectReplacements/Object 1"/></draw:frame></text:p>"#;
    let r = run(
        odt(body, &[("ObjectReplacements/Object 1", &pic[..])]),
        None,
    );
    let f = fwd(&r);
    assert!(f.contains("OCR TEXT FROM IMAGE"), "{f}");
    assert!(f.contains("ObjectReplacements"), "{f}");
    // A replacement image Shield cannot read is signalled.
    let r = run(
        odt(
            body,
            &[("ObjectReplacements/Object 1", b"VCLMTF\x01\x00rest")],
        ),
        None,
    );
    let s = signal(&r, "doc.image_not_inspected").expect("svm signalled");
    assert!(s.detail.contains("SVM"), "{}", s.detail);
}

#[test]
fn odf_tracked_deletions_are_signalled() {
    let body = r#"<text:tracked-changes><text:changed-region text:id="c1"><text:deletion><office:change-info><dc:creator>Kim</dc:creator></office:change-info><text:p>removed sentence</text:p></text:deletion></text:changed-region></text:tracked-changes><text:p>Visible <text:change text:change-id="c1"/>text</text:p>"#;
    let r = run(odt(body, &[]), None);
    let f = fwd(&r);
    assert!(
        f.contains("removed sentence") && f.contains("Visible"),
        "{f}"
    );
    let s = signal(&r, "doc.tracked_deletions").expect("deletions");
    assert_eq!(s.severity, Severity::Low);
    // Characters of the deleted paragraph (not of its author).
    assert!(s.detail.starts_with("15 characters"), "{}", s.detail);
    // No tracked changes: no signal.
    no_signal(
        &run(odt("<text:p>plain</text:p>", &[]), None),
        "doc.tracked_deletions",
    );
}

const W_NS: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
pub(super) const P_NS: &str = "http://schemas.openxmlformats.org/presentationml/2006/main";
pub(super) const A_NS: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
pub(super) const R_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

#[test]
fn docx_document_variables_and_hyperlink_tooltips_are_extracted() {
    let settings = format!(
        r#"<?xml version="1.0"?><w:settings xmlns:w="{W_NS}"><w:docVars><w:docVar w:name="DMS_ID" w:val="variable text for the detectors"/></w:docVars></w:settings>"#
    );
    let body = format!(
        r#"<w:p><w:hyperlink r:id="rIdL" w:tooltip="tooltip text for the detectors" xmlns:r="{R_NS}"><w:r><w:t>link</w:t></w:r></w:hyperlink></w:p>"#
    );
    let r = run(
        docx(
            &body,
            &[("word/settings.xml", settings)],
            &[("rIdL", "hyperlink", "https://example.com", true)],
        ),
        None,
    );
    let f = fwd(&r);
    assert!(
        f.contains("document variable DMS_ID: variable text for the detectors"),
        "{f}"
    );
    assert!(f.contains("tooltip: tooltip text for the detectors"), "{f}");
}

/// A one-slide PPTX: `slide` inside `p:cSld` (background and shape tree),
/// `extra` further parts, `slide_rels` the slide's relationships.
pub(super) fn pptx(
    slide: &str,
    slide_rels: &[(&str, &str, &str, bool)],
    extra: &[(&str, String)],
) -> Vec<u8> {
    let pres_rels = rels(&[("rId1", "slide", "slides/slide1.xml", false)]);
    pptx_with_rels(slide, slide_rels, extra, &pres_rels)
}

/// [`pptx`] with the relationships part of the presentation.
pub(super) fn pptx_with_rels(
    slide: &str,
    slide_rels: &[(&str, &str, &str, bool)],
    extra: &[(&str, String)],
    pres_rels: &str,
) -> Vec<u8> {
    let ct = content_types(
        "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
        "ppt/presentation.xml",
        "",
    );
    let pres = format!(
        r#"<?xml version="1.0"?><p:presentation xmlns:p="{P_NS}" xmlns:r="{R_NS}"><p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst><p:sldSz cx="9144000" cy="6858000"/></p:presentation>"#
    );
    let slide = format!(
        r#"<?xml version="1.0"?><p:sld xmlns:p="{P_NS}" xmlns:a="{A_NS}" xmlns:r="{R_NS}"><p:cSld>{slide}</p:cSld></p:sld>"#
    );
    let slide_rels = rels(slide_rels);
    let root = root_rels("ppt/presentation.xml");
    let mut files: Vec<(&str, &[u8])> = vec![
        ("[Content_Types].xml", ct.as_bytes()),
        ("_rels/.rels", root.as_bytes()),
        ("ppt/presentation.xml", pres.as_bytes()),
        ("ppt/_rels/presentation.xml.rels", pres_rels.as_bytes()),
        ("ppt/slides/slide1.xml", slide.as_bytes()),
        ("ppt/slides/_rels/slide1.xml.rels", slide_rels.as_bytes()),
    ];
    for (n, d) in extra {
        // A part given goes before the usual one.
        files.retain(|(known, _)| known != n);
        files.push((n, d.as_bytes()));
    }
    zip(&files)
}

/// A text shape: `fill` inside `p:spPr`, `rpr` inside `a:rPr`.
pub(super) fn text_shape(fill: &str, rpr: &str, text: &str) -> String {
    format!(
        r#"<p:sp><p:nvSpPr><p:cNvPr id="2" name="t"/></p:nvSpPr><p:spPr><a:xfrm><a:off x="100" y="100"/><a:ext cx="1000000" cy="1000000"/></a:xfrm>{fill}</p:spPr><p:txBody><a:p><a:r><a:rPr lang="en-US">{rpr}</a:rPr><a:t>{text}</a:t></a:r></a:p></p:txBody></p:sp>"#
    )
}

#[test]
fn pptx_hyperlink_tooltips_are_extracted() {
    let shape = r#"<p:spTree><p:sp><p:nvSpPr><p:cNvPr id="2" name="t"/></p:nvSpPr><p:spPr/><p:txBody><a:p><a:r><a:rPr><a:hlinkClick r:id="rIdL" tooltip="slide tooltip for the detectors"/></a:rPr><a:t>link</a:t></a:r></a:p></p:txBody></p:sp></p:spTree>"#;
    let r = run(
        pptx(
            shape,
            &[("rIdL", "hyperlink", "https://example.com", true)],
            &[],
        ),
        None,
    );
    let f = fwd(&r);
    assert!(
        f.contains("tooltip: slide tooltip for the detectors"),
        "{f}"
    );
}

#[test]
fn xlsx_pivot_cache_values_not_in_cells_are_extracted() {
    let s_ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let def = format!(
        r#"<?xml version="1.0"?><pivotCacheDefinition xmlns="{s_ns}"><cacheFields count="1"><cacheField name="Region"><sharedItems><s v="Seoul"/><s v="value only in the pivot cache"/></sharedItems></cacheField></cacheFields></pivotCacheDefinition>"#
    );
    let records = format!(
        r#"<?xml version="1.0"?><pivotCacheRecords xmlns="{s_ns}"><r><x v="0"/><s v="record only in the cache"/><n v="3"/></r></pivotCacheRecords>"#
    );
    let shared = "<si><t>Region</t></si><si><t>Seoul</t></si>";
    let rows = r#"<row r="1"><c r="A1" t="s"><v>0</v></c></row><row r="2"><c r="A2" t="s"><v>1</v></c></row>"#;
    let z = super::tests_audit::xlsx(
        shared,
        &[(rows, "")],
        &[
            ("xl/pivotCache/pivotCacheDefinition1.xml", def.as_bytes()),
            ("xl/pivotCache/pivotCacheRecords1.xml", records.as_bytes()),
        ],
    );
    let r = run(z, None);
    let f = fwd(&r);
    assert!(f.contains("value only in the pivot cache"), "{f}");
    assert!(f.contains("record only in the cache"), "{f}");
    // Values that are cell text are not repeated.
    assert_eq!(f.matches("Seoul").count(), 1, "{f}");
    assert_eq!(f.matches("Region").count(), 1, "{f}");
}

/// Layout, master and theme parts: master background `master_bg` (inside
/// `p:bg`), theme light 1 / dark 1 colours, `layout_tree` shapes.
pub(super) fn pptx_theme(
    master_bg: &str,
    lt1: &str,
    dk1: &str,
    layout_tree: &str,
) -> Vec<(&'static str, String)> {
    let theme = format!(
        r#"<?xml version="1.0"?><a:theme xmlns:a="{A_NS}" name="T"><a:themeElements><a:clrScheme name="S"><a:dk1><a:srgbClr val="{dk1}"/></a:dk1><a:lt1><a:sysClr val="window" lastClr="{lt1}"/></a:lt1><a:dk2><a:srgbClr val="44546A"/></a:dk2><a:lt2><a:srgbClr val="E7E6E6"/></a:lt2><a:accent1><a:srgbClr val="4472C4"/></a:accent1></a:clrScheme></a:themeElements></a:theme>"#
    );
    let master = format!(
        r#"<?xml version="1.0"?><p:sldMaster xmlns:p="{P_NS}" xmlns:a="{A_NS}"><p:cSld><p:bg>{master_bg}</p:bg><p:spTree/></p:cSld><p:clrMap bg1="lt1" tx1="dk1" bg2="lt2" tx2="dk2" accent1="accent1"/></p:sldMaster>"#
    );
    let layout = format!(
        r#"<?xml version="1.0"?><p:sldLayout xmlns:p="{P_NS}" xmlns:a="{A_NS}"><p:cSld><p:spTree>{layout_tree}</p:spTree></p:cSld></p:sldLayout>"#
    );
    vec![
        ("ppt/slideLayouts/slideLayout1.xml", layout),
        (
            "ppt/slideLayouts/_rels/slideLayout1.xml.rels",
            rels(&[(
                "rId1",
                "slideMaster",
                "../slideMasters/slideMaster1.xml",
                false,
            )]),
        ),
        ("ppt/slideMasters/slideMaster1.xml", master),
        (
            "ppt/slideMasters/_rels/slideMaster1.xml.rels",
            rels(&[("rId1", "theme", "../theme/theme1.xml", false)]),
        ),
        ("ppt/theme/theme1.xml", theme),
    ]
}

pub(super) const WHITE: &str = r#"<a:solidFill><a:srgbClr val="FFFFFF"/></a:solidFill>"#;
const SCHEME_BG1: &str = r#"<a:solidFill><a:schemeClr val="bg1"/></a:solidFill>"#;
pub(super) const LAYOUT_REL: (&str, &str, &str, bool) = (
    "rIdLay",
    "slideLayout",
    "../slideLayouts/slideLayout1.xml",
    false,
);

fn hidden_detail(r: &crate::Inspected) -> Option<String> {
    signal(r, "doc.hidden_text").map(|s| s.detail.clone())
}

#[test]
fn pptx_text_coloured_like_its_background_is_hidden() {
    let theme_bg = r#"<p:bgRef idx="1001"><a:schemeClr val="bg1"/></p:bgRef>"#;
    let light = pptx_theme(theme_bg, "FFFFFF", "000000", "");
    let shape = |fill: &str, rpr: &str| {
        format!(
            "<p:spTree>{}</p:spTree>",
            text_shape(fill, rpr, "white words here")
        )
    };
    let case = |bg: &str, tree: &str, parts: &[(&'static str, String)]| {
        run(pptx(&format!("{bg}{tree}"), &[LAYOUT_REL], parts), None)
    };
    // 1. Explicit white slide background, white text, nothing drawn: High.
    let white_bg = format!("<p:bg><p:bgPr>{WHITE}<a:effectLst/></p:bgPr></p:bg>");
    let r = case(&white_bg, &shape("", WHITE), &light);
    assert!(fwd(&r).contains("white words here"));
    let d = hidden_detail(&r).expect("hidden");
    assert!(d.contains("text coloured like the slide background"), "{d}");
    // 2. The background comes from the master through the theme (bg1 ->
    // lt1 = white) and the text is bg1 too: High.
    let r = case("", &shape("", SCHEME_BG1), &light);
    assert!(hidden_detail(&r).is_some_and(|d| d.contains("slide background")));
    // 3. Same with a picture on the slide: Medium (it may be below).
    let pic = r#"<p:pic><p:nvPicPr><p:cNvPr id="3" name="p"/></p:nvPicPr></p:pic>"#;
    let tree = format!(
        "<p:spTree>{pic}{}</p:spTree>",
        text_shape("", SCHEME_BG1, "on picture")
    );
    let r = case("", &tree, &light);
    assert!(hidden_detail(&r).is_none(), "{:?}", hidden_detail(&r));
    let hc = signal(&r, "doc.hidden_content").expect("medium");
    assert!(
        hc.detail.contains("over a picture or shape"),
        "{}",
        hc.detail
    );
    // 4. White text in a white-filled shape: High.
    let r = case("", &shape(WHITE, WHITE), &light);
    assert!(hidden_detail(&r).is_some_and(|d| d.contains("shape fill")));
    // 5. A picture on the layout: Medium, not High.
    let with_logo = pptx_theme(theme_bg, "FFFFFF", "000000", pic);
    let r = case("", &shape("", WHITE), &with_logo);
    assert!(hidden_detail(&r).is_none());
    assert!(signal(&r, "doc.hidden_content").is_some());
}

/// Ordinary decks: white text on a dark background, in a filled shape, in
/// a table, or with a background Shield does not resolve, is not hidden.
#[test]
fn pptx_white_text_on_dark_or_unknown_backgrounds_is_not_flagged() {
    let theme_bg = r#"<p:bgRef idx="1001"><a:schemeClr val="tx1"/></p:bgRef>"#;
    let dark_master = pptx_theme(theme_bg, "FFFFFF", "1F1F1F", "");
    let light_master = pptx_theme(
        r#"<p:bgRef idx="1001"><a:schemeClr val="bg1"/></p:bgRef>"#,
        "FFFFFF",
        "000000",
        "",
    );
    let quiet = |r: &crate::Inspected| {
        assert!(hidden_detail(r).is_none(), "{:?}", hidden_detail(r));
        no_signal(r, "doc.hidden_content");
    };
    let tree = |s: String| format!("<p:spTree>{s}</p:spTree>");
    // Dark master background.
    quiet(&run(
        pptx(
            &tree(text_shape("", WHITE, "title")),
            &[LAYOUT_REL],
            &dark_master,
        ),
        None,
    ));
    // Dark explicit slide background.
    let dark_bg =
        r#"<p:bg><p:bgPr><a:solidFill><a:srgbClr val="002060"/></a:solidFill></p:bgPr></p:bg>"#;
    quiet(&run(
        pptx(
            &format!("{dark_bg}{}", tree(text_shape("", WHITE, "t"))),
            &[LAYOUT_REL],
            &light_master,
        ),
        None,
    ));
    // A shape filled by its theme style, a dark shape fill, a picture
    // background, a shaded background colour, a table.
    let styled = r#"<p:sp><p:nvSpPr><p:cNvPr id="2" name="r"/></p:nvSpPr><p:spPr/><p:style><a:fillRef idx="1"><a:schemeClr val="accent1"/></a:fillRef></p:style><p:txBody><a:p><a:r><a:rPr><a:solidFill><a:srgbClr val="FFFFFF"/></a:solidFill></a:rPr><a:t>button</a:t></a:r></a:p></p:txBody></p:sp>"#;
    quiet(&run(
        pptx(&tree(styled.into()), &[LAYOUT_REL], &light_master),
        None,
    ));
    let blue = r#"<a:solidFill><a:srgbClr val="4472C4"/></a:solidFill>"#;
    quiet(&run(
        pptx(
            &tree(text_shape(blue, WHITE, "t")),
            &[LAYOUT_REL],
            &light_master,
        ),
        None,
    ));
    let pic_bg = r#"<p:bg><p:bgPr><a:blipFill/></p:bgPr></p:bg>"#;
    quiet(&run(
        pptx(
            &format!("{pic_bg}{}", tree(text_shape("", WHITE, "t"))),
            &[LAYOUT_REL],
            &light_master,
        ),
        None,
    ));
    let shaded = r#"<p:bg><p:bgPr><a:solidFill><a:schemeClr val="bg1"><a:lumMod val="25000"/></a:schemeClr></a:solidFill></p:bgPr></p:bg>"#;
    quiet(&run(
        pptx(
            &format!("{shaded}{}", tree(text_shape("", WHITE, "t"))),
            &[LAYOUT_REL],
            &light_master,
        ),
        None,
    ));
    let table = r#"<p:graphicFrame><a:graphic><a:graphicData><a:tbl><a:tr><a:tc><a:txBody><a:p><a:r><a:rPr><a:solidFill><a:srgbClr val="FFFFFF"/></a:solidFill></a:rPr><a:t>header</a:t></a:r></a:p></a:txBody></a:tc></a:tr></a:tbl></a:graphicData></a:graphic></p:graphicFrame>"#;
    quiet(&run(
        pptx(&tree(table.into()), &[LAYOUT_REL], &light_master),
        None,
    ));
    // Black text on the light master: nothing.
    let black = r#"<a:solidFill><a:srgbClr val="000000"/></a:solidFill>"#;
    quiet(&run(
        pptx(
            &tree(text_shape("", black, "t")),
            &[LAYOUT_REL],
            &light_master,
        ),
        None,
    ));
}

/// A colour value of six bytes that are not six ASCII characters is not
/// a colour (it used to be sliced at a byte that is not a character
/// boundary).
#[test]
fn non_ascii_colour_values_are_ignored() {
    let body = r#"<w:p><w:r><w:rPr><w:color w:val="aé345"/></w:rPr><w:t>text</w:t></w:r></w:p>"#;
    let r = run(docx(body, &[], &[]), None);
    assert!(fwd(&r).contains("text"));
    let tree = format!(
        "<p:spTree>{}</p:spTree>",
        text_shape(
            "",
            r#"<a:solidFill><a:srgbClr val="é1234é"/></a:solidFill>"#,
            "t"
        )
    );
    assert!(fwd(&run(pptx(&tree, &[], &[]), None)).contains('t'));
    let char_pr = r##"<hh:charPr id="7" height="1000" textColor="#aé345" shadeColor="none"/>"##;
    let para = r#"<hp:p><hp:run charPrIDRef="7"><hp:t>본문</hp:t></hp:run></hp:p>"#;
    assert!(fwd(&run(super::tests::hwpx(para, char_pr, &[]), None)).contains("본문"));
}

/// Common object properties of an HWP control header (after the id) with
/// the description `desc`.
fn hwp_object(desc: &str) -> Vec<u8> {
    let mut d = vec![0u8; 40];
    let units: Vec<u16> = desc.encode_utf16().collect();
    d.extend_from_slice(&(units.len() as u16).to_le_bytes());
    for u in units {
        d.extend_from_slice(&u.to_le_bytes());
    }
    d
}

#[test]
fn hwp_object_descriptions_are_extracted() {
    use super::tests::{hwp_ctrl, hwp_docinfo, hwp_file, hwp_para};
    let mut sec = hwp_para(0, &[("본문", 0)]);
    sec.extend(hwp_ctrl(
        1,
        b"gso ",
        &hwp_object("picture description for the detectors"),
    ));
    sec.extend(hwp_ctrl(1, b"tbl ", &hwp_object("표 설명")));
    // A control without common object properties: nothing read.
    sec.extend(hwp_ctrl(1, b"%hlk", &hwp_object("not a description")));
    // A truncated one: nothing read, no panic.
    let mut short = hwp_object("cut");
    short.truncate(43);
    sec.extend(hwp_ctrl(1, b"gso ", &short));
    let r = run(hwp_file(0, &hwp_docinfo(), &sec, &[]), None);
    let f = fwd(&r);
    assert!(
        f.contains("alt: picture description for the detectors"),
        "{f}"
    );
    assert!(f.contains("alt: 표 설명"), "{f}");
    assert!(
        !f.contains("not a description") && !f.contains("cut"),
        "{f}"
    );
}

/// An OfficeArt shape container whose property table (`typ`: 0xF00B,
/// 0xF121 or 0xF122) holds a simple property, a name and the description
/// `desc` (complex UTF-16 properties, null-terminated).
pub(super) fn office_art_shape(typ: u16, desc: &str) -> Vec<u8> {
    let w = |s: &str| -> Vec<u8> {
        s.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    };
    let (name, d) = (w("Picture 1"), w(desc));
    let mut body = Vec::new();
    for (opid, op) in [
        (0x007Fu16, 0x0001_0000u32),
        (0x8380, name.len() as u32),
        (0x8381, d.len() as u32),
    ] {
        body.extend_from_slice(&opid.to_le_bytes());
        body.extend_from_slice(&op.to_le_bytes());
    }
    body.extend(name);
    body.extend(d);
    let mut fopt = vec![0x33, 0x00];
    fopt.extend_from_slice(&typ.to_le_bytes());
    fopt.extend_from_slice(&(body.len() as u32).to_le_bytes());
    fopt.extend(body);
    let mut sp = vec![0x0F, 0x00, 0x04, 0xF0];
    sp.extend_from_slice(&(fopt.len() as u32).to_le_bytes());
    sp.extend(fopt);
    sp
}

#[test]
fn doc_shape_descriptions_and_comment_authors_are_extracted() {
    use super::tests::{cfb_file, cfb_stream, doc_file};
    let base = doc_file("Body text here", 0..0, 0, 0x00C1);
    let mut word = cfb_stream(&base, "/WordDocument");
    let mut table = cfb_stream(&base, "/1Table");
    let put32 =
        |b: &mut Vec<u8>, at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    // GrpXstAtnOwners (pair 36) and DggInfo (pair 50) after the table.
    let owners_at = table.len();
    for name in ["Reviewer Kim", "Reviewer Lee"] {
        let u: Vec<u16> = name.encode_utf16().collect();
        table.extend_from_slice(&(u.len() as u16).to_le_bytes());
        table.extend(u.iter().flat_map(|c| c.to_le_bytes()));
    }
    let dgg_at = table.len();
    table.extend(office_art_shape(0xF00B, "description for the detectors"));
    table.extend(office_art_shape(0xF122, "tertiary alt text"));
    put32(&mut word, 154 + 36 * 8, owners_at as u32);
    put32(&mut word, 154 + 36 * 8 + 4, (dgg_at - owners_at) as u32);
    put32(&mut word, 154 + 50 * 8, dgg_at as u32);
    put32(&mut word, 154 + 50 * 8 + 4, (table.len() - dgg_at) as u32);
    let doc = cfb_file(&[("/WordDocument", word.clone()), ("/1Table", table.clone())]);
    let r = run(doc, None);
    let f = fwd(&r);
    assert!(f.contains("Body text here"), "{f}");
    assert!(f.contains("Reviewer Kim\nReviewer Lee"), "{f}");
    assert!(f.contains("alt: description for the detectors"), "{f}");
    assert!(f.contains("alt: tertiary alt text"), "{f}");
    // A property table whose complex data overruns its record is skipped.
    let mut broken = office_art_shape(0xF00B, "never read");
    let k = broken.len();
    broken.truncate(k - 4);
    let fopt_len = u32::from_le_bytes([broken[12], broken[13], broken[14], broken[15]]);
    broken[12..16].copy_from_slice(&(fopt_len - 4).to_le_bytes());
    let mut t2 = table[..dgg_at].to_vec();
    t2.extend(&broken);
    put32(&mut word, 154 + 50 * 8 + 4, (t2.len() - dgg_at) as u32);
    let r = run(cfb_file(&[("/WordDocument", word), ("/1Table", t2)]), None);
    assert!(!fwd(&r).contains("never read"), "{}", fwd(&r));
}

#[test]
fn ppt_and_xls_shape_descriptions_are_extracted() {
    use super::tests::{biff, cfb_stream, ppt_from_stream, xls_file};
    let fixture = |f: &str| {
        std::fs::read(format!("{}/tests/fixtures/{f}", env!("CARGO_MANIFEST_DIR")))
            .expect("fixture")
    };
    let mut stream = cfb_stream(&fixture("ppt_basic.ppt"), "/PowerPoint Document");
    stream.extend(office_art_shape(0xF00B, "slide picture alt text"));
    let r = run(ppt_from_stream(&stream), None);
    assert!(
        fwd(&r).contains("alt: slide picture alt text"),
        "{}",
        fwd(&r)
    );
    let drawing = biff(0x00EC, &office_art_shape(0xF121, "sheet picture alt text"));
    let x = xls_file(&[("Data", 0, 0, &[(0, 0, 0, 0)])], &["cell"], &[], &drawing);
    let r = run(x, None);
    let f = fwd(&r);
    assert!(f.contains("alt: sheet picture alt text"), "{f}");
}
