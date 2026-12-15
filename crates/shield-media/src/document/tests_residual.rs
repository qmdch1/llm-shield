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
