//! Peak resident set size of one inspection, per kind and format, with
//! inputs built to maximise memory (not only size). Each input is
//! inspected in its own child process and the peak is read from the
//! operating system (`/usr/bin/time -l` on macOS, `VmHWM` on Linux), so
//! nothing else of the measuring program counts.
//!
//! ```sh
//! cargo build --release -p shield-media --example mem_peak
//! E=target/release/examples/mem_peak
//! $E list                       # the cases
//! $E gen DIR [CASE...]          # writes the inputs (one file per case)
//! $E all DIR [MODELS] [CASE...] # runs every input in a child, prints a table
//! $E run FILE [MODELS]          # one inspection (what `all` runs)
//! ```
//!
//! `MODELS` is the models directory: without it images and audio are
//! refused (no OCR / speech model) and scanned document pages are refused,
//! so only the parsers are measured. With it, the models are loaded before
//! the "before" sample, which is subtracted: the table shows the memory of
//! the inspection on top of the loaded models.
//!
//! The file name of an input is `<case>.<kind>` (`document`, `image`,
//! `audio`); the inspection uses the defaults of [`InspectConfig`] (20 MiB
//! inputs, per-kind deadlines 20 / 60 / 30 s).

#[path = "../tests/common/docs.rs"]
mod docs;
#[path = "../tests/build/ole.rs"]
mod ole;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use docs::Pdf;
use shield_media::{InspectConfig, MediaInput, MediaInspector, MediaKind};

const MIB: usize = 1024 * 1024;

type Build = fn() -> Vec<u8>;

/// (name, kind, what the input maximises, builder).
fn cases() -> Vec<(&'static str, MediaKind, &'static str, Build)> {
    vec![
        (
            "pdf-objstm-names-8m",
            MediaKind::Document,
            "object stream (Flate) holding one array of 8 MiB of empty names",
            || pdf_objstm(&[array_of(b"/", 8 * MIB)]),
        ),
        (
            "pdf-objstm-names-64m",
            MediaKind::Document,
            "object stream (Flate) holding one array of 64 MiB of empty names",
            || pdf_objstm(&[array_of(b"/", 64 * MIB)]),
        ),
        (
            "pdf-objstm-ints-4x64m",
            MediaKind::Document,
            "four object streams of 64 MiB of integers (the 256 MiB budget)",
            || {
                let a = array_of(b"0 ", 64 * MIB - 64);
                pdf_objstm(&[a.clone(), a.clone(), a.clone(), a])
            },
        ),
        (
            "pdf-raw-ints-16m",
            MediaKind::Document,
            "uncompressed file: one array of 16 MiB of integers",
            || pdf_raw(&array_of(b"0 ", 16 * MIB)),
        ),
        (
            "pdf-shared-resources",
            MediaKind::Document,
            "500 pages sharing one resource dictionary with a 64 KiB array",
            || pdf_shared_resources(500, 64 * 1024),
        ),
        (
            "pdf-tj-string-8m",
            MediaKind::Document,
            "one Tj string of 8 MiB",
            || pdf_content(&tj_string(8 * MIB)),
        ),
        (
            "pdf-tj-string-60m",
            MediaKind::Document,
            "one Tj string of 60 MiB",
            || pdf_content(&tj_string(60 * MIB)),
        ),
        (
            "pdf-tj-array-8m",
            MediaKind::Document,
            "one TJ array of 8 MiB of empty strings",
            || pdf_content(&tj_array(8 * MIB)),
        ),
        (
            "pdf-tj-array-60m",
            MediaKind::Document,
            "one TJ array of 60 MiB of empty strings",
            || pdf_content(&tj_array(60 * MIB)),
        ),
        (
            "pdf-ordinary-500p",
            MediaKind::Document,
            "ordinary: 500 pages of text, 40 link annotations each",
            pdf_ordinary,
        ),
        (
            "docx-4x60m-text",
            MediaKind::Document,
            "DOCX: body, header, footer, footnotes of 60 MiB XML text each",
            docx_big,
        ),
        (
            "xlsx-shared-amplify",
            MediaKind::Document,
            "XLSX: one 256 KiB shared string referenced by 4000 cells",
            xlsx_amplify,
        ),
        (
            "xlsx-60m-shared-tiny",
            MediaKind::Document,
            "XLSX: 60 MiB of tiny shared strings",
            xlsx_tiny_shared,
        ),
        (
            "pptx-500-slides",
            MediaKind::Document,
            "PPTX: 500 slides of 0.5 MiB XML text each",
            pptx_big,
        ),
        (
            "odt-4x60m-text",
            MediaKind::Document,
            "ODT: content, styles, meta, settings of 60 MiB XML text each",
            odt_big,
        ),
        (
            "hwpx-4x60m-text",
            MediaKind::Document,
            "HWPX: four sections of 60 MiB XML text each",
            hwpx_big,
        ),
        (
            "rtf-20m",
            MediaKind::Document,
            "RTF: 20 MiB of text and hex picture data in nested groups",
            rtf_big,
        ),
        (
            "eml-nested-3",
            MediaKind::Document,
            "EML: three nested messages, the innermost with a DOCX of 4x60 MiB XML",
            eml_nested,
        ),
        (
            "hwp-bindata-4x60m",
            MediaKind::Document,
            "HWP 5 (compressed): four BinData BMP pictures inflating to 60 MiB each",
            hwp_bindata,
        ),
        (
            "png-rgba8-40mpx",
            MediaKind::Image,
            "PNG RGBA 8-bit 8192 x 4882 (40 Mpx)",
            || png(8192, 4882, true, false),
        ),
        (
            "png-rgba16-32mpx",
            MediaKind::Image,
            "PNG RGBA 16-bit 8192 x 4096 (the 256 MiB allocation limit)",
            || png(8192, 4096, true, true),
        ),
        ("jpeg-40mpx", MediaKind::Image, "JPEG 8192 x 4882", jpeg_big),
        (
            "gif-16-frames-40mpx",
            MediaKind::Image,
            "GIF: 16 frames of 8192 x 4882",
            gif_big,
        ),
        (
            "tiff-16-pages-40mpx",
            MediaKind::Image,
            "TIFF: 16 pages of 8192 x 4882 RGBA (Deflate)",
            tiff_big,
        ),
        (
            "webp-40mpx",
            MediaKind::Image,
            "WebP lossless 8192 x 4882 RGBA",
            webp_big,
        ),
        (
            "pdf-scanned-jbig2-16",
            MediaKind::Document,
            "PDF: 16 scanned pages, JBIG2 (MMR) 8192 x 4882 each",
            || pdf_scanned("JBIG2Decode", 16),
        ),
        (
            "pdf-scanned-ccitt-16",
            MediaKind::Document,
            "PDF: 16 scanned pages, CCITT G4 8192 x 4882 each",
            || pdf_scanned("CCITTFaxDecode", 16),
        ),
        (
            "pdf-scanned-jpeg-12",
            MediaKind::Document,
            "PDF: 12 scanned pages, JPEG 8192 x 4882 each",
            || pdf_scanned("DCTDecode", 12),
        ),
    ]
}

// ------------------------------------------------------------ text inputs

/// Pseudo-random words (keeps XML parts within the ZIP ratio limit).
fn words(len: usize, seed: u32) -> String {
    const W: [&str; 16] = [
        "revenue",
        "보고서",
        "quarter",
        "notes",
        "회의",
        "budget",
        "draft",
        "계약",
        "summary",
        "plan",
        "결과",
        "figure",
        "table",
        "검토",
        "review",
        "data",
    ];
    let mut x = seed | 1;
    let mut s = String::with_capacity(len + 16);
    while s.len() < len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        s.push_str(W[(x & 15) as usize]);
        s.push_str(&format!("{} ", x % 997));
    }
    s
}

/// `n` bytes of XML elements `<open>words</close>`: a 16 KiB block
/// repeated with one fresh element each time (compresses about 50:1,
/// within the ZIP ratio limit).
fn xml_text(n: usize, open: &str, close: &str, seed: u32) -> String {
    let element = |k: u32| format!("{open}{}{close}", words(200, k));
    let mut block = String::new();
    let mut k = seed.wrapping_mul(7919);
    while block.len() < 16 * 1024 {
        k = k.wrapping_add(1);
        block.push_str(&element(k));
    }
    let mut s = String::with_capacity(n + 2 * block.len());
    while s.len() < n {
        k = k.wrapping_add(1);
        s.push_str(&block);
        s.push_str(&element(k));
    }
    s
}

const W_NS: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";

fn docx_big() -> Vec<u8> {
    let body = |seed| {
        format!(
            r#"<?xml version="1.0"?><w:document xmlns:w="{W_NS}"><w:body>{}</w:body></w:document>"#,
            xml_text(60 * MIB, "<w:p><w:r><w:t>", "</w:t></w:r></w:p>", seed)
        )
    };
    let hdr = |root: &str, seed| {
        format!(
            r#"<?xml version="1.0"?><w:{root} xmlns:w="{W_NS}">{}</w:{root}>"#,
            xml_text(60 * MIB, "<w:p><w:r><w:t>", "</w:t></w:r></w:p>", seed)
        )
    };
    let ct = docs::content_types(
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
        "word/document.xml",
        "",
    );
    let rels = docs::rels(&[
        ("rId1", "header", "header1.xml", false),
        ("rId2", "footer", "footer1.xml", false),
        ("rId3", "footnotes", "footnotes.xml", false),
    ]);
    let (b, h, f, n) = (body(1), hdr("hdr", 2), hdr("ftr", 3), hdr("footnotes", 4));
    docs::zip(&[
        ("[Content_Types].xml", ct.as_bytes()),
        (
            "_rels/.rels",
            docs::root_rels("word/document.xml").as_bytes(),
        ),
        ("word/document.xml", b.as_bytes()),
        ("word/_rels/document.xml.rels", rels.as_bytes()),
        ("word/header1.xml", h.as_bytes()),
        ("word/footer1.xml", f.as_bytes()),
        ("word/footnotes.xml", n.as_bytes()),
    ])
}

const S_NS: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";

fn xlsx(shared: &str, sheets: &[String]) -> Vec<u8> {
    let ct = docs::content_types(
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
        "xl/workbook.xml",
        "",
    );
    let mut list = String::new();
    let mut rels = vec![(
        "rIdS".to_string(),
        "sharedStrings".to_string(),
        "sharedStrings.xml".to_string(),
    )];
    for k in 0..sheets.len() {
        let _ = write!(
            list,
            r#"<sheet name="S{k}" sheetId="{}" r:id="rId{k}"/>"#,
            k + 1
        );
        rels.push((
            format!("rId{k}"),
            "worksheet".into(),
            format!("worksheets/sheet{k}.xml"),
        ));
    }
    let wb = format!(
        r#"<?xml version="1.0"?><workbook xmlns="{S_NS}" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>{list}</sheets></workbook>"#
    );
    let rl: Vec<(&str, &str, &str, bool)> = rels
        .iter()
        .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str(), false))
        .collect();
    let wb_rels = docs::rels(&rl);
    let ss = format!(r#"<?xml version="1.0"?><sst xmlns="{S_NS}">{shared}</sst>"#);
    let xml: Vec<(String, String)> = sheets
        .iter()
        .enumerate()
        .map(|(k, rows)| {
            (
                format!("xl/worksheets/sheet{k}.xml"),
                format!(r#"<?xml version="1.0"?><worksheet xmlns="{S_NS}"><sheetData>{rows}</sheetData></worksheet>"#),
            )
        })
        .collect();
    let root = docs::root_rels("xl/workbook.xml");
    let mut files: Vec<(&str, &[u8])> = vec![
        ("[Content_Types].xml", ct.as_bytes()),
        ("_rels/.rels", root.as_bytes()),
        ("xl/workbook.xml", wb.as_bytes()),
        ("xl/_rels/workbook.xml.rels", wb_rels.as_bytes()),
        ("xl/sharedStrings.xml", ss.as_bytes()),
    ];
    for (n, x) in &xml {
        files.push((n.as_str(), x.as_bytes()));
    }
    docs::zip(&files)
}

fn xlsx_amplify() -> Vec<u8> {
    let shared = format!("<si><t>{}</t></si>", words(256 * 1024, 7));
    let cells = r#"<c t="s"><v>0</v></c>"#.repeat(4000);
    xlsx(&shared, &[format!(r#"<row r="1">{cells}</row>"#)])
}

fn xlsx_tiny_shared() -> Vec<u8> {
    let mut shared = String::new();
    let mut x = 0x2545_f491_u32;
    while shared.len() < 60 * MIB {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        let _ = write!(
            shared,
            "<si/><si/><si/><si/><si/><si/><si/><si/><!--{x:08x}-->"
        );
    }
    xlsx(
        &shared,
        &[r#"<row r="1"><c t="s"><v>0</v></c></row>"#.to_string()],
    )
}

fn pptx_big() -> Vec<u8> {
    let ct = docs::content_types(
        "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
        "ppt/presentation.xml",
        "",
    );
    let a = "http://schemas.openxmlformats.org/drawingml/2006/main";
    let pns = "http://schemas.openxmlformats.org/presentationml/2006/main";
    let r = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    let mut ids = String::new();
    let mut rels = Vec::new();
    let mut slides = Vec::new();
    for k in 0..500 {
        let _ = write!(ids, r#"<p:sldId id="{}" r:id="rId{k}"/>"#, 256 + k);
        rels.push((format!("rId{k}"), format!("slides/slide{k}.xml")));
        slides.push((
            format!("ppt/slides/slide{k}.xml"),
            format!(
                r#"<?xml version="1.0"?><p:sld xmlns:p="{pns}" xmlns:a="{a}"><p:cSld><p:spTree><p:sp><p:txBody>{}</p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#,
                xml_text(MIB / 2, "<a:p><a:r><a:t>", "</a:t></a:r></a:p>", k)
            ),
        ));
    }
    let pres = format!(
        r#"<?xml version="1.0"?><p:presentation xmlns:p="{pns}" xmlns:r="{r}"><p:sldIdLst>{ids}</p:sldIdLst></p:presentation>"#
    );
    let rl: Vec<(&str, &str, &str, bool)> = rels
        .iter()
        .map(|(a, b)| (a.as_str(), "slide", b.as_str(), false))
        .collect();
    let prels = docs::rels(&rl);
    let root = docs::root_rels("ppt/presentation.xml");
    let mut files: Vec<(&str, &[u8])> = vec![
        ("[Content_Types].xml", ct.as_bytes()),
        ("_rels/.rels", root.as_bytes()),
        ("ppt/presentation.xml", pres.as_bytes()),
        ("ppt/_rels/presentation.xml.rels", prels.as_bytes()),
    ];
    for (n, x) in &slides {
        files.push((n.as_str(), x.as_bytes()));
    }
    docs::zip(&files)
}

fn odt_big() -> Vec<u8> {
    let office = "urn:oasis:names:tc:opendocument:xmlns:office:1.0";
    let text = "urn:oasis:names:tc:opendocument:xmlns:text:1.0";
    let part = |root: &str, seed| {
        format!(
            r#"<?xml version="1.0"?><office:{root} xmlns:office="{office}" xmlns:text="{text}"><office:body><office:text>{}</office:text></office:body></office:{root}>"#,
            xml_text(60 * MIB, "<text:p>", "</text:p>", seed)
        )
    };
    let (c, s, m, g) = (
        part("document-content", 1),
        part("document-styles", 2),
        part("document-meta", 3),
        part("document-settings", 4),
    );
    docs::zip(&[
        ("mimetype", b"application/vnd.oasis.opendocument.text"),
        ("content.xml", c.as_bytes()),
        ("styles.xml", s.as_bytes()),
        ("meta.xml", m.as_bytes()),
        ("settings.xml", g.as_bytes()),
    ])
}

fn hwpx_big() -> Vec<u8> {
    let hp = "xmlns:hp=\"http://www.hancom.co.kr/hwpml/2011/paragraph\" xmlns:hs=\"http://www.hancom.co.kr/hwpml/2011/section\" xmlns:hh=\"http://www.hancom.co.kr/hwpml/2011/head\"";
    let header = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><hh:head {hp}><hh:refList><hh:charProperties><hh:charPr id=\"0\" height=\"1000\" textColor=\"#000000\"/></hh:charProperties></hh:refList></hh:head>");
    let secs: Vec<(String, String)> = (0..4)
        .map(|k| {
            (
                format!("Contents/section{k}.xml"),
                format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><hs:sec {hp}>{}</hs:sec>",
                    xml_text(
                        60 * MIB,
                        "<hp:p><hp:run charPrIDRef=\"0\"><hp:t>",
                        "</hp:t></hp:run></hp:p>",
                        k
                    )
                ),
            )
        })
        .collect();
    let items: String = (0..4)
        .map(|k| format!("<opf:item id=\"section{k}\" href=\"Contents/section{k}.xml\" media-type=\"application/xml\"/>"))
        .collect();
    let hpf = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><opf:package xmlns:opf=\"http://www.idpf.org/2007/opf/\"><opf:manifest>{items}</opf:manifest><opf:spine>{}</opf:spine></opf:package>", (0..4).map(|k| format!("<opf:itemref idref=\"section{k}\"/>")).collect::<String>());
    let mut files: Vec<(&str, &[u8])> = vec![
        ("mimetype", b"application/hwp+zip"),
        ("Contents/header.xml", header.as_bytes()),
        ("Contents/content.hpf", hpf.as_bytes()),
    ];
    for (n, x) in &secs {
        files.push((n.as_str(), x.as_bytes()));
    }
    docs::zip(&files)
}

fn rtf_big() -> Vec<u8> {
    let mut body = String::new();
    let mut k = 0;
    while body.len() < 19 * MIB {
        k += 1;
        let _ = write!(
            body,
            "{{\\par {} {{\\b {}}}}}",
            words(2000, k),
            words(200, k + 7)
        );
        if k % 50 == 0 {
            body.push_str("{\\*\\shppict{\\pict\\pngblip ");
            body.push_str(&"89504e47".repeat(4096));
            body.push_str("}}");
        }
    }
    docs::rtf(&body)
}

fn b64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(b.len() * 4 / 3 + b.len() / 54 * 2 + 8);
    for (i, c) in b.chunks(3).enumerate() {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for k in 0..4 {
            if k <= c.len() {
                s.push(A[(n >> (18 - 6 * k)) as usize & 63] as char);
            } else {
                s.push('=');
            }
        }
        if i % 19 == 18 {
            s.push_str("\r\n");
        }
    }
    s
}

fn eml_nested() -> Vec<u8> {
    let docx = docx_big();
    let mut inner = format!(
        "From: a@example.com\r\nSubject: level 3\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\n{}\r\n--b\r\nContent-Type: application/vnd.openxmlformats-officedocument.wordprocessingml.document; name=\"a.docx\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--b--\r\n",
        words(MIB, 1),
        b64(&docx)
    );
    for level in (1..3).rev() {
        inner = format!(
            "From: a@example.com\r\nSubject: level {level}\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b{level}\"\r\n\r\n--b{level}\r\nContent-Type: text/plain\r\n\r\n{}\r\n--b{level}\r\nContent-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--b{level}--\r\n",
            words(MIB, level),
            b64(inner.as_bytes())
        );
    }
    inner.into_bytes()
}

/// A compressed HWP 5 file with one paragraph and four BMP pictures of
/// 60 MiB each (raw deflate, as HWP stores compressed streams).
fn hwp_bindata() -> Vec<u8> {
    let z = |b: &[u8]| miniz_oxide::deflate::compress_to_vec(b, 6);
    let mut shape = vec![0u8; 72];
    shape[14..21].fill(100);
    shape[28..35].fill(100);
    shape[42..46].copy_from_slice(&1000i32.to_le_bytes());
    shape[60..64].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let mut docinfo = ole::hwp_rec(0x15, 0, &shape);
    // 3600 x 5825 x 24-bit BMP: 60 MiB of pixels, mostly white.
    let (w, h) = (3600u32, 5825u32);
    let row = (w * 3).next_multiple_of(4);
    let mut bmp = b"BM".to_vec();
    let size = 54 + row * h;
    bmp.extend_from_slice(&size.to_le_bytes());
    bmp.extend_from_slice(&[0; 4]);
    bmp.extend_from_slice(&54u32.to_le_bytes());
    bmp.extend_from_slice(&40u32.to_le_bytes());
    bmp.extend_from_slice(&w.to_le_bytes());
    bmp.extend_from_slice(&h.to_le_bytes());
    bmp.extend_from_slice(&1u16.to_le_bytes());
    bmp.extend_from_slice(&24u16.to_le_bytes());
    bmp.extend_from_slice(&[0; 24]);
    let mut px = vec![255u8; (row * h) as usize];
    for y in (0..h).step_by(40) {
        let o = (y * row) as usize;
        px[o..o + (w as usize)].fill(0);
    }
    bmp.extend_from_slice(&px);
    let zbmp = z(&bmp);
    let mut extra = Vec::new();
    for id in 1..=4u16 {
        // HWPTAG_BIN_DATA: embedded, extension "bmp".
        let mut d = 0x0001u16.to_le_bytes().to_vec();
        d.extend_from_slice(&id.to_le_bytes());
        d.extend_from_slice(&3u16.to_le_bytes());
        for u in "bmp".encode_utf16() {
            d.extend_from_slice(&u.to_le_bytes());
        }
        docinfo.extend(ole::hwp_rec(0x12, 1, &d));
        extra.push((format!("/BinData/BIN{id:04X}.bmp"), zbmp.clone()));
    }
    let mut t: Vec<u8> = "body text"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    t.extend_from_slice(&13u16.to_le_bytes());
    let mut section = ole::hwp_rec(0x42, 0, &[0u8; 22]);
    section.extend(ole::hwp_rec(0x43, 1, &t));
    let mut head = b"HWP Document File".to_vec();
    head.resize(32, 0);
    head.extend_from_slice(&0x0503_0000u32.to_le_bytes());
    head.extend_from_slice(&1u32.to_le_bytes());
    head.resize(256, 0);
    let mut streams: Vec<(&str, Vec<u8>)> = vec![
        ("/FileHeader", head),
        ("/DocInfo", z(&docinfo)),
        ("/BodyText/Section0", z(&section)),
    ];
    for (p, d) in &extra {
        streams.push((p.as_str(), d.clone()));
    }
    ole::cfb_file(&streams)
}

// ------------------------------------------------------------ image inputs

/// White with black bars (some text-like structure for the detector).
fn pattern(w: u32, h: u32, x: u32, y: u32) -> bool {
    let _ = (w, h);
    (y / 24).is_multiple_of(12) && !(x / 9).is_multiple_of(4) && (x / 400).is_multiple_of(2)
}

fn png(w: u32, h: u32, alpha: bool, sixteen: bool) -> Vec<u8> {
    use image::ImageEncoder as _;
    let ch = if alpha { 4 } else { 3 };
    let bps = if sixteen { 2 } else { 1 };
    let mut px = vec![255u8; (w * h) as usize * ch * bps];
    for y in 0..h {
        for x in 0..w {
            if pattern(w, h, x, y) {
                let o = ((y * w + x) as usize * ch) * bps;
                px[o..o + 3 * bps].fill(0);
            }
        }
    }
    let ty = match (alpha, sixteen) {
        (true, true) => image::ExtendedColorType::Rgba16,
        (true, false) => image::ExtendedColorType::Rgba8,
        (false, true) => image::ExtendedColorType::Rgb16,
        (false, false) => image::ExtendedColorType::Rgb8,
    };
    let mut out = Vec::new();
    image::codecs::png::PngEncoder::new_with_quality(
        &mut out,
        image::codecs::png::CompressionType::Best,
        image::codecs::png::FilterType::Sub,
    )
    .write_image(&px, w, h, ty)
    .expect("png");
    out
}

fn rgb(w: u32, h: u32) -> Vec<u8> {
    let mut px = vec![255u8; (w * h * 3) as usize];
    for y in 0..h {
        for x in 0..w {
            if pattern(w, h, x, y) {
                let o = ((y * w + x) * 3) as usize;
                px[o..o + 3].fill(0);
            }
        }
    }
    px
}

fn jpeg_big() -> Vec<u8> {
    use image::ImageEncoder as _;
    let mut out = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 50)
        .write_image(&rgb(8192, 4882), 8192, 4882, image::ExtendedColorType::Rgb8)
        .expect("jpeg");
    out
}

fn gif_big() -> Vec<u8> {
    let (w, h) = (8192u16, 4882u16);
    let mut out = Vec::new();
    {
        let mut e = image::codecs::gif::GifEncoder::new(&mut out);
        let px = rgb(u32::from(w), u32::from(h));
        let mut rgba = Vec::with_capacity(px.len() / 3 * 4);
        for p in px.chunks(3) {
            rgba.extend_from_slice(&[p[0], p[1], p[2], 255]);
        }
        let img = image::RgbaImage::from_raw(u32::from(w), u32::from(h), rgba).expect("img");
        for k in 0..16u32 {
            let mut f = img.clone();
            f.put_pixel(k, 0, image::Rgba([k as u8, 0, 0, 255]));
            e.encode_frame(image::Frame::new(f)).expect("frame");
        }
    }
    out
}

fn tiff_big() -> Vec<u8> {
    use tiff::encoder::{colortype, Compression, DeflateLevel, TiffEncoder};
    let (w, h) = (8192u32, 4882u32);
    let px = rgb(w, h);
    let mut rgba = Vec::with_capacity(px.len() / 3 * 4);
    for p in px.chunks(3) {
        rgba.extend_from_slice(&[p[0], p[1], p[2], 255]);
    }
    let mut out = std::io::Cursor::new(Vec::new());
    {
        let mut enc = TiffEncoder::new(&mut out)
            .expect("tiff")
            .with_compression(Compression::Deflate(DeflateLevel::Best));
        for _ in 0..16 {
            enc.write_image::<colortype::RGBA8>(w, h, &rgba)
                .expect("page");
        }
    }
    out.into_inner()
}

fn webp_big() -> Vec<u8> {
    use image::ImageEncoder as _;
    let (w, h) = (8192u32, 4882u32);
    let px = rgb(w, h);
    let mut rgba = Vec::with_capacity(px.len() / 3 * 4);
    for p in px.chunks(3) {
        rgba.extend_from_slice(&[p[0], p[1], p[2], 255]);
    }
    let mut out = Vec::new();
    image::codecs::webp::WebPEncoder::new_lossless(&mut out)
        .write_image(&rgba, w, h, image::ExtendedColorType::Rgba8)
        .expect("webp");
    out
}

/// A PDF of `n` pages, each one image of 8192 x 4882 1-bit (JBIG2 MMR /
/// CCITT G4: all white rows) or 8-bit RGB JPEG.
fn pdf_scanned(filter: &str, n: usize) -> Vec<u8> {
    let (w, h) = (8192u32, 4882u32);
    let (dict, data) = match filter {
        "DCTDecode" => (docs::jpeg_dict(w, h), jpeg_big()),
        "CCITTFaxDecode" => (
            format!("/Type /XObject /Subtype /Image /Width {w} /Height {h} /ColorSpace /DeviceGray /BitsPerComponent 1 /Filter /CCITTFaxDecode /DecodeParms << /K -1 /Columns {w} /Rows {h} /BlackIs1 false >>"),
            g4_white(h),
        ),
        _ => {
            // Embedded JBIG2 page: page information + an immediate generic
            // region coded with MMR (G4 rows).
            let mut seg = Vec::new();
            let mut pi = Vec::new();
            pi.extend_from_slice(&w.to_be_bytes());
            pi.extend_from_slice(&h.to_be_bytes());
            pi.extend_from_slice(&[0; 8]);
            pi.push(0);
            pi.extend_from_slice(&[0, 0]);
            seg.extend_from_slice(&0u32.to_be_bytes());
            seg.extend_from_slice(&[48, 0, 1]);
            seg.extend_from_slice(&(pi.len() as u32).to_be_bytes());
            seg.extend_from_slice(&pi);
            let g4 = g4_white(h);
            let mut gr = Vec::new();
            gr.extend_from_slice(&w.to_be_bytes());
            gr.extend_from_slice(&h.to_be_bytes());
            gr.extend_from_slice(&[0; 8]);
            gr.push(0);
            gr.push(1);
            gr.extend_from_slice(&g4);
            seg.extend_from_slice(&1u32.to_be_bytes());
            seg.extend_from_slice(&[38, 0, 1]);
            seg.extend_from_slice(&(gr.len() as u32).to_be_bytes());
            seg.extend_from_slice(&gr);
            (
                format!("/Type /XObject /Subtype /Image /Width {w} /Height {h} /ColorSpace /DeviceGray /BitsPerComponent 1 /Filter /JBIG2Decode"),
                seg,
            )
        }
    };
    let images: Vec<(String, Vec<u8>)> = (0..n).map(|_| (dict.clone(), data.clone())).collect();
    docs::scanned_pdf(&images, "")
}

/// CCITT G4 rows that repeat the (white) reference line: one vertical-0
/// code (`1`) per row.
fn g4_white(rows: u32) -> Vec<u8> {
    let bits = rows as usize;
    let mut out = vec![0xFFu8; bits.div_ceil(8)];
    // EOFB.
    out.extend_from_slice(&[0x00, 0x10, 0x01]);
    out
}

// ------------------------------------------------------------ PDF inputs

fn array_of(unit: &[u8], len: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(len + 2);
    v.push(b'[');
    while v.len() + unit.len() < len + 1 {
        v.extend_from_slice(unit);
    }
    v.push(b']');
    v
}

/// A one-page PDF whose objects 10.. are the members of object streams,
/// one stream per member.
fn pdf_objstm(members: &[Vec<u8>]) -> Vec<u8> {
    let mut p = Pdf::new();
    let catalog = p.reserve();
    let pages = p.reserve();
    let content = p.flate("", b"BT /F1 12 Tf 72 720 Td (ordinary text) Tj ET");
    let font = p.add(docs::HELVETICA);
    let page = p.add(format!(
        "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {font} 0 R >> >> /Contents {content} 0 R >>"
    ));
    p.set(
        pages,
        format!("<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>"),
    );
    p.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    for (k, m) in members.iter().enumerate() {
        let head = format!("{} 0 ", 1000 + k);
        let mut data = head.clone().into_bytes();
        data.extend_from_slice(m);
        p.flate(&format!("/Type /ObjStm /N 1 /First {}", head.len()), &data);
    }
    p.finish(catalog, None)
}

/// A one-page PDF with an uncompressed object `body`.
fn pdf_raw(body: &[u8]) -> Vec<u8> {
    let mut p = Pdf::new();
    let catalog = p.reserve();
    let pages = p.reserve();
    let page = p.add(format!(
        "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] >>"
    ));
    p.set(
        pages,
        format!("<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>"),
    );
    p.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    p.add(body);
    p.finish(catalog, None)
}

fn pdf_shared_resources(pages_n: usize, array: usize) -> Vec<u8> {
    let mut p = Pdf::new();
    let catalog = p.reserve();
    let pages = p.reserve();
    let font = p.add(docs::HELVETICA);
    let mut res = format!("<< /Font << /F1 {font} 0 R >> /X ").into_bytes();
    res.extend(array_of(b"/", array));
    res.extend_from_slice(b" >>");
    let res = p.add(res);
    let content = p.flate("", b"BT /F1 12 Tf 72 720 Td (ordinary text) Tj ET");
    let kids: Vec<String> = (0..pages_n)
        .map(|_| {
            let k = p.add(format!(
                "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources {res} 0 R /Contents {content} 0 R >>"
            ));
            format!("{k} 0 R")
        })
        .collect();
    p.set(
        pages,
        format!(
            "<< /Type /Pages /Kids [{}] /Count {pages_n} >>",
            kids.join(" ")
        ),
    );
    p.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    p.finish(catalog, None)
}

fn tj_string(len: usize) -> Vec<u8> {
    let mut c = b"BT /F1 12 Tf 72 720 Td (".to_vec();
    c.resize(c.len() + len, b'A');
    c.extend_from_slice(b") Tj ET");
    c
}

fn tj_array(len: usize) -> Vec<u8> {
    let mut c = b"BT /F1 12 Tf 72 720 Td ".to_vec();
    c.extend(array_of(b"()", len));
    c.extend_from_slice(b" TJ ET");
    c
}

/// A one-page PDF with `content` (Flate) and Helvetica as `/F1`.
fn pdf_content(content: &[u8]) -> Vec<u8> {
    let mut p = Pdf::new();
    let catalog = p.reserve();
    let pages = p.reserve();
    let font = p.add(docs::HELVETICA);
    let cs = p.flate("", content);
    let page = p.add(format!(
        "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cs} 0 R >>"
    ));
    p.set(
        pages,
        format!("<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>"),
    );
    p.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    p.finish(catalog, None)
}

/// 500 pages of text with link annotations: what a long report looks like.
fn pdf_ordinary() -> Vec<u8> {
    let mut p = Pdf::new();
    let catalog = p.reserve();
    let pages = p.reserve();
    let font = p.add(docs::HELVETICA);
    let mut kids = Vec::new();
    for n in 0..500 {
        let mut c = String::from("BT /F1 10 Tf 12 TL 72 760 Td\n");
        for l in 0..55 {
            let _ = writeln!(
                c,
                "(Page {n} line {l}: quarterly figures, revenue and the notes to the accounts.) '"
            );
        }
        c.push_str("ET");
        let cs = p.flate("", c.as_bytes());
        let annots: Vec<String> = (0..40)
            .map(|a| {
                let o = p.add(format!(
                    "<< /Type /Annot /Subtype /Link /Rect [72 {} 300 {}] /Border [0 0 0] /A << /S /URI /URI (https://example.com/report/{n}/{a}) >> >>",
                    700 - a * 12,
                    710 - a * 12
                ));
                format!("{o} 0 R")
            })
            .collect();
        kids.push(p.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cs} 0 R /Annots [{}] >>",
            annots.join(" ")
        )));
    }
    let refs: Vec<String> = kids.iter().map(|k| format!("{k} 0 R")).collect();
    p.set(
        pages,
        format!(
            "<< /Type /Pages /Kids [{}] /Count {} >>",
            refs.join(" "),
            kids.len()
        ),
    );
    p.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    p.finish(catalog, None)
}

// ------------------------------------------------------------ driver

fn kind_name(k: MediaKind) -> &'static str {
    match k {
        MediaKind::Image => "image",
        MediaKind::Audio => "audio",
        MediaKind::Document => "document",
    }
}

/// Resident set size of this process in KiB (`ps`).
fn rss_kib() -> u64 {
    std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok())
        .unwrap_or(0)
}

/// Peak resident set size of this process in KiB, where the system keeps
/// it (Linux).
fn hwm_kib() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let l = s.lines().find(|l| l.starts_with("VmHWM:"))?;
    l.split_whitespace().nth(1)?.parse().ok()
}

fn selected(names: &[String]) -> Vec<(&'static str, MediaKind, &'static str, Build)> {
    cases()
        .into_iter()
        .filter(|c| names.is_empty() || names.iter().any(|n| c.0.starts_with(n.as_str())))
        .collect()
}

fn gen(dir: &Path, names: &[String]) {
    std::fs::create_dir_all(dir).expect("dir");
    for (name, kind, _, build) in selected(names) {
        let path = dir.join(format!("{name}.{}", kind_name(kind)));
        if path.exists() {
            continue;
        }
        let b = build();
        std::fs::write(&path, &b).expect("write");
        eprintln!("{name}: {} bytes", b.len());
    }
}

fn run(file: &Path, models: Option<&Path>) {
    let kind = match file.extension().and_then(|e| e.to_str()) {
        Some("image") => MediaKind::Image,
        Some("audio") => MediaKind::Audio,
        _ => MediaKind::Document,
    };
    let mut cfg = InspectConfig {
        models_dir: models.map_or_else(|| PathBuf::from("/nonexistent"), Path::to_path_buf),
        ..InspectConfig::default()
    };
    cfg.audio.enabled = kind == MediaKind::Audio;
    // `MEM_PEAK_THREADS`: OCR and speech threads per inspection (default:
    // the configuration defaults, 4).
    if let Some(t) = std::env::var("MEM_PEAK_THREADS")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        cfg.ocr.threads = t;
        cfg.audio.threads = t;
    }
    let inspector = MediaInspector::new(&cfg).expect("inspector");
    let _ = inspector.warm_up();
    let bytes = std::fs::read(file).expect("read");
    let input = MediaInput {
        kind,
        declared_mime: None,
        filename: None,
        bytes,
    };
    let before = rss_kib();
    let t0 = Instant::now();
    let r = inspector.inspect(&input, inspector.deadline_for(kind));
    let ms = t0.elapsed().as_millis();
    let outcome = match &r {
        Ok(i) => format!("ok ({} bytes forwarded)", i.stats.output_bytes),
        Err(e) => format!("{}: {e}", e.code()),
    };
    drop(r);
    let hwm = hwm_kib()
        .map(|k| format!(" hwm_kib={k}"))
        .unwrap_or_default();
    println!("RESULT before_kib={before} ms={ms}{hwm} outcome={outcome}");
}

fn all(dir: &Path, models: Option<&Path>, names: &[String]) {
    gen(dir, names);
    let exe = std::env::current_exe().expect("exe");
    println!("| case | input | outcome | before (MiB) | peak (MiB) | inspection (MiB) | ms |");
    println!("|---|---|---|---|---|---|---|");
    // The cases, then any other input in DIR (`<name>.<kind>`, made with
    // other tools, e.g. audio encoded with afconvert).
    let mut list: Vec<(String, PathBuf, String)> = selected(names)
        .into_iter()
        .map(|(name, kind, what, _)| {
            (
                name.to_string(),
                dir.join(format!("{name}.{}", kind_name(kind))),
                what.to_string(),
            )
        })
        .collect();
    let mut extra: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|d| d.filter_map(|e| e.ok().map(|e| e.path())).collect())
        .unwrap_or_default();
    extra.sort();
    for p in extra {
        let stem = p
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let known = cases().iter().any(|c| c.0 == stem);
        let wanted = names.is_empty() || names.iter().any(|n| stem.starts_with(n.as_str()));
        if !known && wanted {
            list.push((stem, p, "external input".to_string()));
        }
    }
    for (name, path, what) in list {
        let mut cmd = if cfg!(target_os = "macos") {
            let mut c = std::process::Command::new("/usr/bin/time");
            c.arg("-l").arg(&exe);
            c
        } else {
            std::process::Command::new(&exe)
        };
        cmd.arg("run").arg(&path);
        if let Some(m) = models {
            cmd.arg(m);
        }
        let out = cmd.output().expect("child");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let line = stdout
            .lines()
            .find(|l| l.starts_with("RESULT "))
            .unwrap_or("");
        let field = |k: &str| -> Option<u64> {
            line.split_whitespace()
                .find_map(|w| w.strip_prefix(k))
                .and_then(|v| v.parse().ok())
        };
        let before = field("before_kib=").unwrap_or(0);
        let peak = field("hwm_kib=").or_else(|| {
            stderr
                .lines()
                .find(|l| l.contains("maximum resident set size"))
                .and_then(|l| l.split_whitespace().next())
                .and_then(|v| v.parse::<u64>().ok())
                .map(|b| b / 1024)
        });
        let outcome = line.split_once("outcome=").map_or_else(
            || format!("child failed: {}", out.status),
            |(_, o)| o.to_string(),
        );
        let outcome: String = outcome.chars().take(90).collect();
        let ms = field("ms=").unwrap_or(0);
        let size = std::fs::metadata(&path).map_or(0, |m| m.len());
        match peak {
            Some(p) => println!(
                "| {name} | {what} ({:.1} MiB) | {outcome} | {} | {} | {} | {ms} |",
                size as f64 / MIB as f64,
                before / 1024,
                p / 1024,
                p.saturating_sub(before) / 1024
            ),
            None => println!(
                "| {name} | {what} | {outcome} | {} | ? | ? | {ms} |",
                before / 1024
            ),
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("list") => {
            for (name, kind, what, _) in cases() {
                println!("{name} ({}): {what}", kind_name(kind));
            }
        }
        Some("gen") if args.len() >= 2 => gen(Path::new(&args[1]), &args[2..]),
        Some("run") if args.len() >= 2 => run(Path::new(&args[1]), args.get(2).map(Path::new)),
        Some("all") if args.len() >= 2 => {
            let (models, names) = match args.get(2) {
                Some(m) if Path::new(m).is_dir() => (Some(Path::new(m)), &args[3..]),
                _ => (None, &args[2..]),
            };
            all(Path::new(&args[1]), models, names);
        }
        _ => eprintln!("usage: mem_peak list | gen DIR [CASE..] | all DIR [MODELS] [CASE..] | run FILE [MODELS]"),
    }
}
