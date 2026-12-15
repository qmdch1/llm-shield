//! Tests of the second audit: what parsers hold in memory, and text
//! locations of the office formats that must be extracted, signalled or
//! refused.

use super::tests::docs::*;
use super::tests::{fwd, high, run, run_cfg, signal};
use super::DocumentConfig;
use crate::MediaError;

const S_NS: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const R_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

/// An XLSX package with one shared-string table and the given sheets
/// (`sheetData` contents and extra worksheet elements after it).
pub(super) fn xlsx(shared: &str, sheets: &[(&str, &str)], extra: &[(&str, &[u8])]) -> Vec<u8> {
    let ct = content_types(
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
        "xl/workbook.xml",
        "",
    );
    let mut list = String::new();
    let mut rel_list = vec![(
        "rIdS".to_string(),
        "sharedStrings".to_string(),
        "sharedStrings.xml".to_string(),
    )];
    for k in 0..sheets.len() {
        list.push_str(&format!(
            r#"<sheet name="S{k}" sheetId="{}" r:id="rId{k}"/>"#,
            k + 1
        ));
        rel_list.push((
            format!("rId{k}"),
            "worksheet".into(),
            format!("worksheets/sheet{k}.xml"),
        ));
    }
    let wb = format!(
        r#"<?xml version="1.0"?><workbook xmlns="{S_NS}" xmlns:r="{R_NS}"><sheets>{list}</sheets></workbook>"#
    );
    let rl: Vec<(&str, &str, &str, bool)> = rel_list
        .iter()
        .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str(), false))
        .collect();
    let wb_rels = rels(&rl);
    let ss = format!(r#"<?xml version="1.0"?><sst xmlns="{S_NS}">{shared}</sst>"#);
    let sheet_xml: Vec<(String, String)> = sheets
        .iter()
        .enumerate()
        .map(|(k, (rows, after))| {
            (
                format!("xl/worksheets/sheet{k}.xml"),
                format!(
                    r#"<?xml version="1.0"?><worksheet xmlns="{S_NS}" xmlns:r="{R_NS}"><sheetData>{rows}</sheetData>{after}</worksheet>"#
                ),
            )
        })
        .collect();
    let root = root_rels("xl/workbook.xml");
    let mut files: Vec<(&str, &[u8])> = vec![
        ("[Content_Types].xml", ct.as_bytes()),
        ("_rels/.rels", root.as_bytes()),
        ("xl/workbook.xml", wb.as_bytes()),
        ("xl/_rels/workbook.xml.rels", wb_rels.as_bytes()),
        ("xl/sharedStrings.xml", ss.as_bytes()),
    ];
    for (n, x) in &sheet_xml {
        files.push((n.as_str(), x.as_bytes()));
    }
    files.extend_from_slice(extra);
    zip(&files)
}

/// `len` bytes of pseudo-random lowercase words (stays within the ZIP
/// ratio limit).
pub(super) fn noisy(len: usize, seed: u32) -> String {
    let mut x = seed | 1;
    let mut s = String::with_capacity(len + 16);
    while s.len() < len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        for k in 0..(3 + x % 6) {
            s.push(char::from(b'a' + ((x >> (k * 4)) % 26) as u8));
        }
        s.push(' ');
    }
    s
}

/// A shared string referenced by many cells is not copied once per cell:
/// cell text is collected up to a bound, the cells are still classified.
#[test]
fn xlsx_shared_string_references_are_bounded() {
    let big = "A".repeat(256 * 1024);
    let shared = format!("<si><t>{big}</t></si>");
    let cells = r#"<c t="s"><v>0</v></c>"#.repeat(4000);
    let rows = format!(r#"<row r="1" hidden="1">{cells}</row>"#);
    let z = xlsx(&shared, &[(rows.as_str(), "")], &[]);
    // About 1 GB of cell text if every reference were copied.
    assert!(z.len() < 512 * 1024, "{}", z.len());
    let r = run(z, None);
    let f = fwd(&r);
    assert!(f.contains("AAAA"), "{}", &f[..200.min(f.len())]);
    // Every referencing cell is still counted as hidden content.
    let hc = signal(&r, "doc.hidden_content").expect("hidden row");
    assert!(
        hc.detail.contains(&format!("{} chars", 4000 * big.len())),
        "{}",
        hc.detail
    );
}

/// Shared strings are charged to the parsed-memory budget (a 64 MiB part of
/// tiny strings holds 2.5 times its size).
#[test]
fn xlsx_shared_strings_are_charged() {
    // Empty strings (24 bytes each), with a comment now and then so that
    // the part stays within the ZIP ratio limit.
    let mut shared = String::new();
    let mut x = 0x2545_f491_u32;
    for _ in 0..1_000_000 {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        shared.push_str(&format!(
            "<si/><si/><si/><si/><si/><si/><si/><si/><!--{x:08x}-->"
        ));
    }
    let z = xlsx(
        &shared,
        &[(r#"<row r="1"><c t="s"><v>0</v></c></row>"#, "")],
        &[],
    );
    let e = run_cfg(z, None, None, &DocumentConfig::default()).unwrap_err();
    assert!(
        matches!(
            e,
            MediaError::TooLarge {
                what: "parsed_bytes",
                ..
            }
        ),
        "{e}"
    );
}

/// Text past the document's collected-text budget is not kept, but it is
/// still classified: vanished text at the end of a long body is found.
#[test]
fn text_past_the_collected_budget_is_still_classified() {
    let mut body = String::new();
    let mut k = 0;
    while body.len() < 5 * 1024 * 1024 {
        k += 1;
        body.push_str(&w_p(&noisy(1000, k)));
    }
    body.push_str(
        r#"<w:p><w:r><w:rPr><w:vanish/></w:rPr><w:t>hidden at the very end</w:t></w:r></w:p>"#,
    );
    let r = run(docx(&body, &[], &[]), None);
    assert!(fwd(&r).len() <= 1024 * 1024 + 1, "{}", fwd(&r).len());
    let h = signal(&r, "doc.hidden_text").expect("hidden text");
    assert!(h.detail.contains("vanished"), "{}", h.detail);
    assert!(signal(&r, "doc.text_truncated").is_some());
}

/// Inspected-only text (never forwarded, read by the detectors) is
/// bounded like the forwarded text.
#[test]
fn inspected_only_text_is_bounded() {
    let param = noisy(3 * 1024 * 1024, 9);
    let section = format!(
        r#"<hp:p><hp:run charPrIDRef="0"><hp:ctrl><hp:fieldBegin type="HYPERLINK"><hp:parameters><hp:stringParam name="Command">{param}</hp:stringParam></hp:parameters></hp:fieldBegin></hp:ctrl><hp:t>visible text</hp:t></hp:run></hp:p>"#
    );
    let r = run(super::tests::hwpx(&section, "", &[]), None);
    let inspected_only: usize = r
        .extracted_text
        .iter()
        .filter(
            |c| matches!(&c.source, crate::TextSource::Embedded { part, .. } if part == "fields"),
        )
        .map(|c| c.text.len())
        .sum();
    assert!(
        (1..=1024 * 1024).contains(&inspected_only),
        "{inspected_only}"
    );
    let t = signal(&r, "doc.text_truncated").expect("truncated");
    assert!(t.detail.contains("inspected-only"), "{}", t.detail);
    assert!(fwd(&r).contains("visible text"));
}

/// Sheet headers / footers and data-validation messages are shown by
/// Excel (printed pages, the input message of a selected cell): they are
/// extracted.
#[test]
fn xlsx_headers_footers_and_validation_messages_are_extracted() {
    let after = r#"<dataValidations count="1"><dataValidation type="list" sqref="A1" promptTitle="Prompt title text" prompt="Prompt message text" errorTitle="Error title text" error="Error message text"><formula1>"first choice,second choice"</formula1></dataValidation></dataValidations><headerFooter><oddHeader>&amp;CHeader text on every page</oddHeader><oddFooter>&amp;LFooter text on every page</oddFooter><firstHeader>First page header text</firstHeader></headerFooter>"#;
    let z = xlsx(
        "<si><t>cell text</t></si>",
        &[(r#"<row r="1"><c r="A1" t="s"><v>0</v></c></row>"#, after)],
        &[],
    );
    let r = run(z, None);
    let f = fwd(&r);
    for t in [
        "cell text",
        "Header text on every page",
        "Footer text on every page",
        "First page header text",
        "Prompt title text",
        "Prompt message text",
        "Error title text",
        "Error message text",
        "first choice,second choice",
    ] {
        assert!(f.contains(t), "{t} missing\n{f}");
    }
}

/// A picture is OCR'd wherever the package stores it: an image part
/// outside the `media` folder, referenced by an image relationship.
#[test]
fn ooxml_pictures_outside_media_are_ocrd() {
    let pic = jpeg(64, 64);
    let body = w_p("body text");
    let ct = content_types(
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
        "word/document.xml",
        "",
    );
    let doc = docx_body(&body);
    let root = root_rels("word/document.xml");
    let r = rels(&[("rId5", "image", "pics/photo.jpeg", false)]);
    let z = zip(&[
        ("[Content_Types].xml", ct.as_bytes()),
        ("_rels/.rels", root.as_bytes()),
        ("word/document.xml", doc.as_bytes()),
        ("word/_rels/document.xml.rels", r.as_bytes()),
        ("word/pics/photo.jpeg", &pic),
    ]);
    let r = run(z, None);
    assert!(
        fwd(&r).contains("OCR TEXT FROM IMAGE"),
        "{}",
        super::tests::dump(&r)
    );
}

/// External data connections of a workbook (database queries, web
/// queries, text imports) fetch data from elsewhere when refreshed: they
/// are signalled and their details are extracted.
#[test]
fn xlsx_data_connections_are_signalled() {
    let conns = format!(
        r#"<?xml version="1.0"?><connections xmlns="{S_NS}"><connection id="1" name="Sales query" description="Connection description text" type="1"><dbPr connection="DSN=sales;UID=reader" command="SELECT secret FROM table"/></connection><connection id="2" name="Web" type="4"><webPr url="https://example.com/data"/></connection><connection id="3" name="Import" type="6"><textPr sourceFile="\\server\share\data.csv"/></connection></connections>"#
    );
    let z = xlsx(
        "<si><t>cell</t></si>",
        &[(r#"<row r="1"><c r="A1" t="s"><v>0</v></c></row>"#, "")],
        &[("xl/connections.xml", conns.as_bytes())],
    );
    let r = run(z, None);
    let s = signal(&r, "doc.external_reference").expect("signal");
    assert!(s.detail.contains("data connection"), "{}", s.detail);
    assert!(
        high(&r, "doc.external_reference"),
        "UNC source: {}",
        s.detail
    );
    let f = fwd(&r);
    for t in [
        "Connection description text",
        "SELECT secret FROM table",
        "https://example.com/data",
    ] {
        assert!(f.contains(t), "{t} missing\n{f}");
    }
}

/// An HWP paragraph's character shapes are looked up by position, not
/// scanned per character: many characters and many shape runs take
/// linear-logarithmic time.
#[test]
fn hwp_character_shape_lookup_is_not_quadratic() {
    use super::tests::{hwp_docinfo, hwp_file, hwp_rec};
    let n = 400_000u32;
    let mut text = Vec::new();
    for _ in 0..n {
        text.extend_from_slice(&u16::from(b'A').to_le_bytes());
    }
    // One run at 0, then runs that start past the paragraph: a backwards
    // scan from the end visits all of them for every character.
    let mut shapes = Vec::new();
    shapes.extend_from_slice(&0u32.to_le_bytes());
    shapes.extend_from_slice(&0u32.to_le_bytes());
    for _ in 0..n {
        shapes.extend_from_slice(&u32::MAX.to_le_bytes());
        shapes.extend_from_slice(&0u32.to_le_bytes());
    }
    let mut section = hwp_rec(0x42, 0, &[0u8; 22]);
    section.extend(hwp_rec(0x43, 1, &text));
    section.extend(hwp_rec(0x44, 1, &shapes));
    let file = hwp_file(1, &hwp_docinfo(), &section, &[]);
    let t = std::time::Instant::now();
    let r = run(file, None);
    assert!(fwd(&r).contains("AAAA"));
    assert!(
        t.elapsed() < std::time::Duration::from_secs(3),
        "{:?}",
        t.elapsed()
    );
}

/// Resident set size of this process in MiB (`ps`).
fn rss_mib() -> u64 {
    std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<u64>()
                .ok()
        })
        .map_or(0, |k| k / 1024)
}

/// An XLS shared string referenced by many `LABELSST` cells is not copied
/// once per cell: cell text is collected up to a bound, every cell is
/// still classified.
#[test]
fn xls_shared_string_references_are_bounded() {
    let big = "B".repeat(60_000);
    let cells: Vec<(u16, u16, u32, u16)> = (0..20_000u32)
        .map(|k| ((k / 100) as u16, (k % 100) as u16, 0, 0))
        .collect();
    let file = super::tests::xls_file(&[("Hidden", 1, 0, &cells)], &[big.as_str()], &[], &[]);
    // About 1.2 GB of cell text if every reference were copied.
    assert!(file.len() < 512 * 1024, "{}", file.len());
    let peak = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let base = rss_mib();
    let sampler = {
        let (peak, done) = (peak.clone(), done.clone());
        std::thread::spawn(move || {
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                peak.fetch_max(rss_mib(), std::sync::atomic::Ordering::Relaxed);
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        })
    };
    let r = run(file, None);
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = sampler.join();
    eprintln!(
        "xls: resident set {base} MiB before, {} MiB peak (sampled)",
        peak.load(std::sync::atomic::Ordering::Relaxed)
    );
    assert!(fwd(&r).contains("BBBB"));
    let hc = signal(&r, "doc.hidden_content").expect("hidden sheet");
    assert!(
        hc.detail.contains(&format!("{} chars", 20_000 * big.len())),
        "{}",
        hc.detail
    );
}

/// Page images beyond the OCR budget are not decoded: they are reported
/// as over the budget, not decoded and then dropped.
#[test]
fn pdf_images_beyond_the_ocr_budget_are_not_decoded() {
    let mut p = Pdf::new();
    let catalog = p.reserve();
    let pages = p.reserve();
    let font = p.add(HELVETICA);
    let jpg = jpeg(64, 64);
    let mut kids = Vec::new();
    for k in 0..18 {
        // Pages 17 and 18: a JPEG 2000 image that cannot be decoded.
        let im = if k < 16 {
            p.stream(&jpeg_dict(64, 64), &jpg)
        } else {
            p.stream(
                "/Type /XObject /Subtype /Image /Width 64 /Height 64 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /JPXDecode",
                b"not a codestream",
            )
        };
        let content = format!(
            "BT /F1 12 Tf 72 720 Td (page {k} text) Tj ET q 200 0 0 200 72 300 cm /Im1 Do Q"
        );
        let cs = p.stream("", content.as_bytes());
        kids.push(p.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im1 {im} 0 R >> /Font << /F1 {font} 0 R >> >> /Contents {cs} 0 R >>"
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
    let r = run(p.finish(catalog, None), None);
    let s = signal(&r, "doc.image_not_inspected").expect("skipped images");
    assert!(s.detail.contains("max_images"), "{}", s.detail);
    assert!(
        !s.detail.contains("JPX"),
        "decoded before the budget check: {}",
        s.detail
    );
}

/// MP3 frame search over dense free-format header candidates, against an
/// ordinary MP3 (time per byte). Measurement only:
/// `cargo test -p shield-media --release --lib mp3_free_format -- --ignored --nocapture`.
#[test]
#[ignore = "measurement"]
fn mp3_free_format_candidates_measurement() {
    let time = |b: Vec<u8>| {
        let n = b.len();
        let input = crate::MediaInput {
            kind: crate::MediaKind::Audio,
            declared_mime: None,
            filename: None,
            bytes: b,
        };
        let t = std::time::Instant::now();
        let r = crate::audio::prepare(
            &crate::audio::AudioConfig::default(),
            &input,
            crate::Deadline::after(std::time::Duration::from_secs(600)),
        );
        let e = t.elapsed();
        (n, e, r.map(|_| ()).map_err(|e| e.code()))
    };
    let ordinary = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/audio_ko_injection.mp3"),
    )
    .expect("fixture");
    let (n, e, r) = time(ordinary.repeat(30));
    eprintln!(
        "ordinary MP3: {n} bytes in {e:?} ({:.1} ns/byte) {r:?}",
        e.as_nanos() as f64 / n as f64
    );
    let types = [
        (0xFBu8, 0x00u8),
        (0xFB, 0x04),
        (0xFB, 0x08),
        (0xF3, 0x00),
        (0xF3, 0x04),
        (0xF3, 0x08),
        (0xE3, 0x00),
        (0xE3, 0x04),
        (0xE3, 0x08),
    ];
    for (label, len, pick) in [
        (
            "random of 9 free-format types every 4 bytes",
            4 * 1024 * 1024,
            0u8,
        ),
        (
            "one free-format type every 4 bytes, others between",
            4 * 1024 * 1024,
            1,
        ),
        (
            "free-format candidate every 4 bytes, alternating 2 types",
            4 * 1024 * 1024,
            2,
        ),
    ] {
        let mut b = Vec::with_capacity(len);
        let mut x = 0x9E37_79B9u32;
        let mut g = 0usize;
        while b.len() < len {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let t = match pick {
                0 => types[(x % 9) as usize],
                1 => {
                    types[if g.is_multiple_of(577) {
                        0
                    } else {
                        1 + (x % 8) as usize
                    }]
                }
                _ => types[g % 2],
            };
            b.extend_from_slice(&[0xFF, t.0, t.1, 0x00]);
            g += 1;
        }
        let (n, e, r) = time(b);
        eprintln!(
            "{label}: {n} bytes in {e:?} ({:.1} ns/byte) {r:?}",
            e.as_nanos() as f64 / n as f64
        );
    }
    // The densest layout the header rules allow: a candidate every 3
    // bytes (`FF h1 h2`), 21 header classes (7 layer / version / CRC
    // classes x 3 sample rates), picked at random.
    let h1s = [0xF2u8, 0xF4, 0xF6, 0xFA, 0xFC, 0xFE, 0xE2];
    for len in [1024 * 1024, 4 * 1024 * 1024] {
        // Real frames first (the item is sniffed as MP3), then the layout.
        let mut b = ordinary[..4096].to_vec();
        let mut x = 0x2545_F491u32;
        while b.len() < len {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let h1 = h1s[(x % 7) as usize];
            let sr = ((x >> 8) % 3) as u8;
            b.extend_from_slice(&[0xFF, h1, sr << 2]);
        }
        let (n, e, r) = time(b);
        eprintln!(
            "candidate every 3 bytes, 21 classes: {n} bytes in {e:?} ({:.1} ns/byte) {r:?}",
            e.as_nanos() as f64 / n as f64
        );
    }
}
