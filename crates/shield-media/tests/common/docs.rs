//! Builders for test documents (PDF, ZIP / OOXML / ODF, RTF). Shared by the
//! integration tests and the crate's unit tests (`#[path]` include), so it
//! only uses std, miniz_oxide, crc32fast and image.
#![allow(dead_code)]

use std::fmt::Write as _;

/// A minimal PDF writer: objects are numbered from 1 in insertion order.
#[derive(Default, Clone)]
pub struct Pdf {
    objs: Vec<Vec<u8>>,
    /// Extra bytes before `%PDF-` (polyglot tests).
    pub prefix: Vec<u8>,
    /// Extra trailer entries, e.g. `/Encrypt 9 0 R`.
    pub trailer_extra: String,
}

impl Pdf {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserves an object number (fill it with [`Pdf::set`]).
    pub fn reserve(&mut self) -> u32 {
        self.objs.push(b"null".to_vec());
        self.objs.len() as u32
    }

    pub fn set(&mut self, n: u32, body: impl AsRef<[u8]>) {
        self.objs[n as usize - 1] = body.as_ref().to_vec();
    }

    pub fn add(&mut self, body: impl AsRef<[u8]>) -> u32 {
        self.objs.push(body.as_ref().to_vec());
        self.objs.len() as u32
    }

    /// A stream object; `dict` is the inside of `<< >>` without `/Length`.
    pub fn stream(&mut self, dict: &str, data: &[u8]) -> u32 {
        self.add(stream_body(dict, data))
    }

    /// A FlateDecode stream.
    pub fn flate(&mut self, dict: &str, data: &[u8]) -> u32 {
        let z = miniz_oxide::deflate::compress_to_vec_zlib(data, 6);
        self.stream(&format!("{dict} /Filter /FlateDecode"), &z)
    }

    /// Serialises the file with a classic xref table.
    pub fn finish(&self, root: u32, info: Option<u32>) -> Vec<u8> {
        let mut out = self.prefix.clone();
        let base = out.len();
        out.extend_from_slice(b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n");
        let mut offsets = Vec::new();
        for (i, body) in self.objs.iter().enumerate() {
            offsets.push(out.len() - base);
            out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }
        let xref = out.len() - base;
        let mut x = format!("xref\n0 {}\n0000000000 65535 f \n", self.objs.len() + 1);
        for o in &offsets {
            let _ = writeln!(x, "{o:010} 00000 n ");
        }
        out.extend_from_slice(x.as_bytes());
        let info = info.map(|i| format!(" /Info {i} 0 R")).unwrap_or_default();
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root {root} 0 R{info} {} >>\nstartxref\n{xref}\n%%EOF\n",
                self.objs.len() + 1,
                self.trailer_extra
            )
            .as_bytes(),
        );
        out
    }
}

pub fn stream_body(dict: &str, data: &[u8]) -> Vec<u8> {
    let mut b = format!("<< {dict} /Length {} >>\nstream\n", data.len()).into_bytes();
    b.extend_from_slice(data);
    b.extend_from_slice(b"\nendstream");
    b
}

/// Appends an incremental update that redefines objects.
pub fn incremental_update(
    base: &[u8],
    updates: &[(u32, Vec<u8>)],
    root: u32,
    size: u32,
) -> Vec<u8> {
    let s = String::from_utf8_lossy(base);
    let prev: usize = s
        .rfind("startxref")
        .and_then(|p| s[p + 9..].split_whitespace().next()?.parse().ok())
        .expect("startxref");
    let mut out = base.to_vec();
    let mut offsets = Vec::new();
    for (n, body) in updates {
        offsets.push((*n, out.len()));
        out.extend_from_slice(format!("{n} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref = out.len();
    let mut x = String::from("xref\n0 1\n0000000000 65535 f \n");
    for (n, o) in &offsets {
        let _ = writeln!(x, "{n} 1\n{o:010} 00000 n ");
    }
    out.extend_from_slice(x.as_bytes());
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {size} /Root {root} 0 R /Prev {prev} >>\nstartxref\n{xref}\n%%EOF\n"
        )
        .as_bytes(),
    );
    out
}

pub const HELVETICA: &str =
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>";

/// A PDF with one page per content stream, font `/F1` = Helvetica and
/// `/F2` = a Korean CID font (Identity-H + ToUnicode, CIDs 1.. map to
/// `korean` characters). Returns the bytes.
pub fn pdf_pages(contents: &[&[u8]], korean: &str) -> Vec<u8> {
    let mut p = Pdf::new();
    let (bytes, _) = pdf_pages_with(&mut p, contents, korean, "", "");
    let _ = bytes;
    p.finish(1, None)
}

/// Like [`pdf_pages`] but with extra page dictionary entries and access to
/// the builder (object 1 = catalog, 2 = pages). Returns (unused, page
/// object numbers).
pub fn pdf_pages_with(
    p: &mut Pdf,
    contents: &[&[u8]],
    korean: &str,
    page_extra: &str,
    res_extra: &str,
) -> (Vec<u8>, Vec<u32>) {
    let catalog = p.reserve();
    let pages = p.reserve();
    let f1 = p.add(HELVETICA);
    let f2 = korean_font(p, korean);
    let mut kids = Vec::new();
    for c in contents {
        let cs = p.flate("", c);
        let page = p.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {f1} 0 R /F2 {f2} 0 R >> {res_extra} >> /Contents {cs} 0 R {page_extra} >>"
        ));
        kids.push(page);
    }
    let kid_refs: Vec<String> = kids.iter().map(|k| format!("{k} 0 R")).collect();
    p.set(
        pages,
        format!(
            "<< /Type /Pages /Kids [{}] /Count {} >>",
            kid_refs.join(" "),
            kids.len()
        ),
    );
    p.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    (Vec::new(), kids)
}

/// Type0 / Identity-H font whose CID n (1-based) is the n-th char of
/// `chars`, mapped by a ToUnicode CMap (bfchar + one bfrange).
pub fn korean_font(p: &mut Pdf, chars: &str) -> u32 {
    let mut cmap = String::from(
        "/CIDInit /ProcSet findresource begin 12 dict begin begincmap\n/CMapName /Test-UCS def\n1 begincodespacerange <0000> <FFFF> endcodespacerange\n",
    );
    let list: Vec<char> = chars.chars().collect();
    let _ = writeln!(cmap, "{} beginbfchar", list.len());
    for (i, c) in list.iter().enumerate() {
        let mut u = [0u16; 2];
        let enc: String = c
            .encode_utf16(&mut u)
            .iter()
            .map(|x| format!("{x:04X}"))
            .collect();
        let _ = writeln!(cmap, "<{:04X}> <{enc}>", i + 1);
    }
    cmap.push_str("endbfchar\n1 beginbfrange <0100> <0102> <0041> endbfrange\nendcmap CMapName currentdict /CMap defineresource pop end end\n");
    let tu = p.flate("", cmap.as_bytes());
    let desc = p.add(
        "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /NanumGothic /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /DW 1000 /CIDToGIDMap /Identity >>",
    );
    p.add(format!(
        "<< /Type /Font /Subtype /Type0 /BaseFont /NanumGothic /Encoding /Identity-H /DescendantFonts [{desc} 0 R] /ToUnicode {tu} 0 R >>"
    ))
}

/// Type0 / Identity-H font over an Adobe-Korea1 CFF CIDFont *without* a
/// ToUnicode CMap (what macOS Quartz writes for Korean text).
pub fn korea1_font(p: &mut Pdf) -> u32 {
    let desc = p.add(
        "<< /Type /Font /Subtype /CIDFontType0 /BaseFont /AAAAAB+AppleSDGothicNeo-Regular /CIDSystemInfo << /Registry (Adobe) /Ordering (Korea1) /Supplement 0 >> /DW 1000 >>",
    );
    p.add(format!(
        "<< /Type /Font /Subtype /Type0 /BaseFont /AAAAAB+AppleSDGothicNeo-Regular /Encoding /Identity-H /DescendantFonts [{desc} 0 R] >>"
    ))
}

/// Hex string of CIDs 1..=n for the Korean font.
pub fn cids(range: std::ops::RangeInclusive<u16>) -> String {
    let s: String = range.map(|c| format!("{c:04X}")).collect();
    format!("<{s}>")
}

/// A ZIP archive (deflate).
pub fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    zip_with(files, None)
}

/// A ZIP archive; `fake_size` overrides the declared uncompressed size of
/// every entry (bomb / lie tests).
pub fn zip_with(files: &[(&str, &[u8])], fake_size: Option<u32>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in files {
        let comp = miniz_oxide::deflate::compress_to_vec(data, 6);
        let crc = crc32fast::hash(data);
        let size = fake_size.unwrap_or(data.len() as u32);
        let off = out.len() as u32;
        let mut lh = Vec::new();
        lh.extend_from_slice(b"PK\x03\x04");
        lh.extend_from_slice(&20u16.to_le_bytes());
        lh.extend_from_slice(&0u16.to_le_bytes());
        lh.extend_from_slice(&8u16.to_le_bytes());
        lh.extend_from_slice(&[0; 4]);
        lh.extend_from_slice(&crc.to_le_bytes());
        lh.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        lh.extend_from_slice(&size.to_le_bytes());
        lh.extend_from_slice(&(name.len() as u16).to_le_bytes());
        lh.extend_from_slice(&0u16.to_le_bytes());
        lh.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&lh);
        out.extend_from_slice(&comp);
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&8u16.to_le_bytes());
        central.extend_from_slice(&[0; 4]);
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0; 12]);
        central.extend_from_slice(&off.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_off = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

pub const W_NS: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
const R_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const RT: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

pub fn content_types(main_ct: &str, main: &str, extra: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/><Default Extension="jpeg" ContentType="image/jpeg"/><Override PartName="/{main}" ContentType="{main_ct}"/>{extra}</Types>"#
    )
}

pub fn root_rels(main: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{RT}/officeDocument" Target="{main}"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>"#
    )
}

pub fn rels(list: &[(&str, &str, &str, bool)]) -> String {
    let mut s = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">"#,
    );
    for (id, ty, target, external) in list {
        let mode = if *external {
            r#" TargetMode="External""#
        } else {
            ""
        };
        let _ = write!(
            s,
            r#"<Relationship Id="{id}" Type="{RT}/{ty}" Target="{target}"{mode}/>"#
        );
    }
    s.push_str("</Relationships>");
    s
}

pub const DOCX_CT: &str =
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml";

/// `<w:body>` inner XML -> document.xml.
pub fn docx_body(body: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="{W_NS}" xmlns:r="{R_NS}" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006"><w:body>{body}</w:body></w:document>"#
    )
}

/// A DOCX with `body` (inner `<w:body>` XML), extra parts and extra
/// document relationships.
pub fn docx(
    body: &str,
    parts: &[(&str, String)],
    doc_rels: &[(&str, &str, &str, bool)],
) -> Vec<u8> {
    let ct = content_types(DOCX_CT, "word/document.xml", "");
    let mut files: Vec<(String, Vec<u8>)> = vec![
        ("[Content_Types].xml".into(), ct.into_bytes()),
        ("_rels/.rels".into(), root_rels("word/document.xml").into_bytes()),
        ("word/document.xml".into(), docx_body(body).into_bytes()),
        ("word/_rels/document.xml.rels".into(), rels(doc_rels).into_bytes()),
        (
            "docProps/core.xml".into(),
            r#"<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>Quarterly plan</dc:title><dc:creator>Kim</dc:creator></cp:coreProperties>"#.as_bytes().to_vec(),
        ),
    ];
    for (n, d) in parts {
        files.push(((*n).to_string(), d.clone().into_bytes()));
    }
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice()))
        .collect();
    zip(&refs)
}

pub fn w_p(text: &str) -> String {
    format!("<w:p><w:r><w:t xml:space=\"preserve\">{text}</w:t></w:r></w:p>")
}

/// An RTF document.
pub fn rtf(body: &str) -> Vec<u8> {
    format!("{{\\rtf1\\ansi\\ansicpg1252\\deff0{{\\fonttbl{{\\f0 Arial;}}}}{{\\colortbl;\\red255\\green255\\blue255;\\red0\\green0\\blue0;}}{body}}}").into_bytes()
}

/// A small RGB JPEG.
pub fn jpeg(w: u32, h: u32) -> Vec<u8> {
    use image::ImageEncoder;
    let img = vec![200u8; (w * h * 3) as usize];
    let mut out = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 85)
        .write_image(&img, w, h, image::ExtendedColorType::Rgb8)
        .expect("jpeg");
    out
}

/// A PDF page that only draws an image XObject `/Im1` (a scanned page).
/// `image_obj` is the dictionary + data of the image stream.
pub fn scanned_pdf(images: &[(String, Vec<u8>)], extra_content: &str) -> Vec<u8> {
    let mut p = Pdf::new();
    let catalog = p.reserve();
    let pages = p.reserve();
    let f1 = p.add(HELVETICA);
    let mut kids = Vec::new();
    for (dict, data) in images {
        let im = p.stream(dict, data);
        let content = format!("q 612 0 0 792 0 0 cm /Im1 Do Q\n{extra_content}");
        let cs = p.stream("", content.as_bytes());
        kids.push(p.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im1 {im} 0 R >> /Font << /F1 {f1} 0 R >> >> /Contents {cs} 0 R >>"
        )));
    }
    let kid_refs: Vec<String> = kids.iter().map(|k| format!("{k} 0 R")).collect();
    p.set(
        pages,
        format!(
            "<< /Type /Pages /Kids [{}] /Count {} >>",
            kid_refs.join(" "),
            kids.len()
        ),
    );
    p.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    p.finish(catalog, None)
}

/// Image stream dictionary for a JPEG of `w` x `h`.
pub fn jpeg_dict(w: u32, h: u32) -> String {
    format!("/Type /XObject /Subtype /Image /Width {w} /Height {h} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode")
}
