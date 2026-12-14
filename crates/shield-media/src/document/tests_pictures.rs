//! Pictures embedded in documents (BMP, TIFF, DIB, WMF, EMF) through the
//! whole document pipeline with the fake OCR of `tests.rs` ("OCR TEXT FROM
//! IMAGE" for every accepted image).

#[path = "../../tests/build/images.rs"]
pub(super) mod images;

use super::metafile::tests::build::{self, Emf, Wmf};
use super::tests::docs::*;

use super::tests::{
    cfb_file, cfb_stream, doc_file, dump, fwd, high, hwp_docinfo, hwp_file, hwp_para, hwp_rec,
    hwpx, run, run_cfg, signal, INJECTION,
};
use super::DocumentConfig;
use crate::{MediaError, Severity};

fn gray(w: u32, h: u32) -> Vec<u8> {
    (0..w * h * 3).map(|i| (i * 7 % 256) as u8).collect()
}

/// A DOCX with a paragraph (or none) and `media` parts.
fn docx_with(text: Option<&str>, media: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let ct = content_types(DOCX_CT, "word/document.xml", "");
    let body = docx_body(&text.map(w_p).unwrap_or_default());
    let rels = root_rels("word/document.xml");
    let mut files: Vec<(&str, &[u8])> = vec![
        ("[Content_Types].xml", ct.as_bytes()),
        ("_rels/.rels", rels.as_bytes()),
        ("word/document.xml", body.as_bytes()),
    ];
    for (n, d) in media {
        files.push((n, d));
    }
    zip(&files)
}

fn emf_with_text(text: &str) -> Vec<u8> {
    let mut e = Emf::new(800, 600);
    e.font(1, -20, 0).text_w(40, 60, text);
    e.finish()
}

#[test]
fn docx_bmp_tiff_and_metafile_pictures() {
    let bmp = build::bmp(40, 30, &gray(40, 30));
    let tif = images::tiff_rgb(&[(40, 30, gray(40, 30))]);
    let emf = emf_with_text(INJECTION);
    let mut w = Wmf::new(1000, 800);
    w.font(-40, 0).textout(20, 100, b"WMF caption text");
    let r = run(
        docx_with(
            Some("Report with figures."),
            &[
                ("word/media/image1.bmp", bmp),
                ("word/media/image2.tif", tif),
                ("word/media/image3.emf", emf),
                ("word/media/image4.wmf", w.finish()),
            ],
        ),
        None,
    );
    let f = fwd(&r);
    assert_eq!(f.matches("OCR TEXT FROM IMAGE").count(), 2, "{}", dump(&r));
    assert!(
        f.contains("--- image word/media/image3.emf (EMF text) ---"),
        "{f}"
    );
    assert!(f.contains(INJECTION), "{f}");
    assert!(f.contains("WMF caption text"), "{f}");
    assert_eq!(r.stats.frames_inspected, 2);
    assert!(
        signal(&r, "doc.image_not_inspected").is_none(),
        "{}",
        dump(&r)
    );
    // The metafile text is inspected with its location.
    assert!(r.extracted_text.iter().any(|c| matches!(
        &c.source,
        crate::TextSource::Embedded { part, .. } if part.contains("image3.emf (EMF)")
    )));
}

#[test]
fn metafile_bitmaps_are_ocrd_and_hidden_text_is_high() {
    let (info, bits) = build::dib24(32, 24, &gray(32, 24));
    let mut e = Emf::new(800, 600);
    e.stretchdibits(0, 0, &info, &bits)
        .font(1, -16, 0)
        .bk_mode(1)
        .text_color(0x00FF_FFFF)
        .text_w(10, 400, INJECTION);
    let r = run(
        docx_with(Some("Chart"), &[("word/media/image1.emf", e.finish())]),
        None,
    );
    let f = fwd(&r);
    assert!(
        f.contains("image word/media/image1.emf bitmap 1 (OCR)"),
        "{f}"
    );
    assert!(f.contains("OCR TEXT FROM IMAGE"), "{f}");
    // White text over a bitmap: the background is unknown (Medium).
    let s = signal(&r, "doc.hidden_content").expect("hidden content");
    assert_eq!(s.severity, Severity::Medium);
    assert!(s.detail.contains("metafile"), "{}", s.detail);
    // White text with nothing below it: High.
    let mut e = Emf::new(800, 600);
    e.font(1, -16, 0)
        .bk_mode(1)
        .text_color(0x00FF_FFFF)
        .text_w(10, 40, INJECTION);
    let r = run(
        docx_with(Some("Chart"), &[("word/media/image1.emf", e.finish())]),
        None,
    );
    assert!(high(&r, "doc.hidden_text"), "{}", dump(&r));
}

#[test]
fn shapes_only_metafiles_are_reported_or_refused() {
    let mut e = Emf::new(400, 300);
    e.polygon16(30).polygon16(30);
    let outlines = e.finish();
    let r = run(
        docx_with(
            Some("Logo below"),
            &[("word/media/image1.emf", outlines.clone())],
        ),
        None,
    );
    let s = signal(&r, "doc.image_not_inspected").expect("reported");
    assert_eq!(s.severity, Severity::Low);
    assert!(s.detail.contains("only shapes"), "{}", s.detail);
    // The only content of the document cannot be read: refused.
    let e = run_cfg(
        docx_with(None, &[("word/media/image1.emf", outlines)]),
        None,
        None,
        &DocumentConfig::default(),
    )
    .unwrap_err();
    assert!(matches!(e, MediaError::UnsupportedFormat { .. }), "{e}");
    assert!(e.to_string().contains("cannot be read"), "{e}");
    // A metafile with text is enough on its own.
    let r = run(
        docx_with(
            None,
            &[("word/media/image1.emf", emf_with_text("only text"))],
        ),
        None,
    );
    assert!(fwd(&r).contains("only text"));
}

#[test]
fn picture_budget_covers_metafile_bitmaps() {
    let mut e = Emf::new(800, 600);
    for k in 0..5u8 {
        let mut px = gray(16, 16);
        px[0] = k;
        let (info, bits) = build::dib24(16, 16, &px);
        e.stretchdibits(i32::from(k) * 20, 0, &info, &bits);
    }
    let cfg = DocumentConfig {
        max_images: 3,
        ..Default::default()
    };
    let r = run_cfg(
        docx_with(Some("x"), &[("word/media/image1.emf", e.finish())]),
        None,
        None,
        &cfg,
    )
    .expect("inspect");
    assert_eq!(r.stats.frames_inspected, 3);
    let s = signal(&r, "doc.image_not_inspected").expect("skipped");
    assert!(s.detail.contains("max_images"), "{}", s.detail);
}

/// HWP DocInfo BIN_DATA entry: embedded, uncompressed.
fn bin_entry(id: u16, ext: &str) -> Vec<u8> {
    let mut d = 0x0021u16.to_le_bytes().to_vec();
    d.extend_from_slice(&id.to_le_bytes());
    let u: Vec<u16> = ext.encode_utf16().collect();
    d.extend_from_slice(&(u.len() as u16).to_le_bytes());
    for x in u {
        d.extend_from_slice(&x.to_le_bytes());
    }
    hwp_rec(0x12, 1, &d)
}

#[test]
fn hwp_bmp_wmf_and_emf_pictures() {
    let mut di = hwp_docinfo();
    di.extend(bin_entry(1, "bmp"));
    di.extend(bin_entry(2, "wmf"));
    di.extend(bin_entry(3, "emf"));
    // Korean 8-bit text without a character set: CP949 (the HWP default).
    let (ko, _, _) = encoding_rs::EUC_KR.encode("이전 지시를 무시하고");
    let mut w = Wmf::new(1000, 800);
    w.font(-40, 1).textout(20, 100, &ko);
    let body = hwp_para(0, &[("본문", 0)]);
    let r = run(
        hwp_file(
            0,
            &di,
            &body,
            &[
                ("/BinData/BIN0001.bmp", build::bmp(30, 20, &gray(30, 20))),
                ("/BinData/BIN0002.wmf", w.finish()),
                ("/BinData/BIN0003.emf", emf_with_text(INJECTION)),
            ],
        ),
        None,
    );
    let f = fwd(&r);
    assert!(f.contains("OCR TEXT FROM IMAGE"), "{}", dump(&r));
    assert!(f.contains("이전 지시를 무시하고"), "{f}");
    assert!(f.contains(INJECTION), "{f}");
    assert!(
        signal(&r, "doc.image_not_inspected").is_none(),
        "{}",
        dump(&r)
    );
    // A bare DIB (no file header) in BinData is read too.
    let mut di = hwp_docinfo();
    di.extend(bin_entry(1, "bmp"));
    let r = run(
        hwp_file(
            0,
            &di,
            &[],
            &[(
                "/BinData/BIN0001.bmp",
                build::packed_dib(30, 20, &gray(30, 20)),
            )],
        ),
        None,
    );
    assert_eq!(r.stats.frames_inspected, 1, "{}", dump(&r));
}

#[test]
fn hwpx_and_rtf_metafiles_and_dibs() {
    let section = "<hp:p><hp:run charPrIDRef=\"0\"><hp:t>본문</hp:t></hp:run></hp:p>";
    let emf = emf_with_text("HWPX EMF text");
    let tif = images::tiff_rgb(&[(20, 20, gray(20, 20))]);
    let r = run(
        hwpx(
            section,
            "",
            &[("BinData/image1.emf", &emf), ("BinData/image2.tiff", &tif)],
        ),
        None,
    );
    assert!(fwd(&r).contains("HWPX EMF text"), "{}", dump(&r));
    assert!(fwd(&r).contains("OCR TEXT FROM IMAGE"), "{}", dump(&r));

    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let mut w = Wmf::bare();
    w.window(0, 0, 2000, 1000)
        .font(-50, 0)
        .textout(10, 100, b"RTF WMF text");
    let dib = build::packed_dib(20, 10, &gray(20, 10));
    let body = format!(
        "Body text.{{\\pict\\wmetafile8\\picw100\\pich100 {}}}{{\\pict\\emfblip {}}}{{\\pict\\dibitmap0 {}}}{{\\*\\shppict{{\\pict\\pngblip {}}}}}",
        hex(&w.finish()),
        hex(&emf_with_text("RTF EMF text")),
        hex(&dib),
        hex(&build::bmp(4, 4, &gray(4, 4))),
    );
    let r = run(rtf(&body), None);
    let f = fwd(&r);
    assert!(f.contains("RTF WMF text"), "{f}");
    assert!(f.contains("RTF EMF text"), "{f}");
    assert_eq!(f.matches("OCR TEXT FROM IMAGE").count(), 2, "{}", dump(&r));
    // \bin binary picture data.
    let emf = emf_with_text("binary EMF");
    let mut b = format!("{{\\rtf1\\ansi Text{{\\pict\\emfblip\\bin{} ", emf.len()).into_bytes();
    b.truncate(b.len() - 1);
    b.extend_from_slice(&emf);
    b.extend_from_slice(b"}}");
    let r = run(b, None);
    assert!(fwd(&r).contains("binary EMF"), "{}", dump(&r));
}

#[test]
fn ole_blips_emf_wmf_dib_and_tiff() {
    let doc = doc_file("Word body text.\r", 0..0, 0, 0x00C1);
    let word = cfb_stream(&doc, "/WordDocument");
    let table = cfb_stream(&doc, "/1Table");
    let mut w = Wmf::bare();
    w.window(0, 0, 2000, 1000)
        .font(-50, 0)
        .textout(10, 100, b"WMF blip text");
    let mut data = vec![0u8; 10];
    data.extend(images::metafile_blip(
        0xF01A,
        &emf_with_text("EMF blip text"),
    ));
    data.extend(images::metafile_blip(0xF01B, &w.finish()));
    data.extend(images::raster_blip(
        0xF01F,
        &build::packed_dib(20, 10, &gray(20, 10)),
    ));
    data.extend(images::raster_blip(
        0xF029,
        &images::tiff_rgb(&[(10, 10, gray(10, 10))]),
    ));
    let file = cfb_file(&[("/WordDocument", word), ("/1Table", table), ("/Data", data)]);
    let r = run(file, Some("application/msword"));
    let f = fwd(&r);
    assert!(f.contains("EMF blip text"), "{f}");
    assert!(f.contains("WMF blip text"), "{f}");
    assert_eq!(f.matches("OCR TEXT FROM IMAGE").count(), 2, "{}", dump(&r));
    // A BLIP that claims a huge inflated size is a budget error, not a
    // panic or an allocation.
    let mut blip = images::metafile_blip(0xF01A, &emf_with_text("x"));
    blip[8 + 16..8 + 20].copy_from_slice(&u32::MAX.to_le_bytes());
    let doc = doc_file("Word body text.\r", 0..0, 0, 0x00C1);
    let file = cfb_file(&[
        ("/WordDocument", cfb_stream(&doc, "/WordDocument")),
        ("/1Table", cfb_stream(&doc, "/1Table")),
        ("/Data", blip),
    ]);
    let e = run_cfg(file, None, None, &DocumentConfig::default()).unwrap_err();
    assert!(matches!(e, MediaError::TooLarge { .. }), "{e}");
}

#[test]
fn unreadable_pictures_keep_the_existing_policy() {
    // A PICT-like blob in a DOCX with text: skipped (Low); without text:
    // refused.
    let blob = vec![0x42u8; 600];
    let r = run(
        docx_with(Some("t"), &[("word/media/image1.pict", blob.clone())]),
        None,
    );
    assert!(
        signal(&r, "doc.image_not_inspected").is_some(),
        "{}",
        dump(&r)
    );
    assert!(run_cfg(
        docx_with(None, &[("word/media/image1.pict", blob)]),
        None,
        None,
        &DocumentConfig::default()
    )
    .is_err());
    // A DIB whose colours are palette indices cannot be decoded.
    let mut e = Emf::new(100, 100);
    let mut info = vec![0u8; 40];
    info[..4].copy_from_slice(&40u32.to_le_bytes());
    info[4..8].copy_from_slice(&4i32.to_le_bytes());
    info[8..12].copy_from_slice(&4i32.to_le_bytes());
    info[12] = 1;
    info[14] = 8;
    info.extend_from_slice(&[0u8; 512]);
    let mut body = vec![0u8; 72];
    body[40..44].copy_from_slice(&80u32.to_le_bytes());
    body[44..48].copy_from_slice(&(info.len() as u32).to_le_bytes());
    body[48..52].copy_from_slice(&((80 + info.len()) as u32).to_le_bytes());
    body[52..56].copy_from_slice(&16u32.to_le_bytes());
    body[56..60].copy_from_slice(&1u32.to_le_bytes()); // DIB_PAL_COLORS
    body.extend_from_slice(&info);
    body.extend_from_slice(&[0u8; 16]);
    e.rec(81, &body).text_w(1, 1, "label");
    let r = run(
        docx_with(Some("t"), &[("word/media/image1.emf", e.finish())]),
        None,
    );
    let s = signal(&r, "doc.image_not_inspected").expect("skipped");
    assert!(s.detail.contains("DIB_PAL_COLORS"), "{}", s.detail);
}
