//! Format detection for documents. Only the content decides: the declared
//! MIME type is compared against it ([`check_declared`]), the file name only
//! produces a signal.

use super::zip::Archive;
use super::{Ctx, DocumentConfig};
use crate::{MediaError, MediaKind, Severity};

/// First-level detection result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Detected {
    /// `%PDF-` at `offset` (0, or within the first 1024 bytes of a file
    /// that also ends like a PDF).
    Pdf {
        offset: usize,
    },
    /// A ZIP archive; OOXML / ODF is decided from its contents.
    Zip,
    Rtf,
    /// An OLE compound file; the kind is decided from its streams.
    Ole,
    Text(TextEncoding),
    Refused {
        mime: &'static str,
        reason: &'static str,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TextEncoding {
    /// UTF-8; `bom` = starts with EF BB BF.
    Utf8 {
        bom: bool,
    },
    Utf16Le,
    Utf16Be,
    /// Not Unicode: a legacy encoding decided by [`super::encoding`].
    Legacy,
}

/// OOXML document kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OoxmlKind {
    Docx,
    Xlsx,
    Pptx,
}

impl OoxmlKind {
    pub(crate) fn mime(self) -> &'static str {
        match self {
            Self::Docx => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            Self::Xlsx => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            Self::Pptx => {
                "application/vnd.openxmlformats-officedocument.presentationml.presentation"
            }
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Docx => "DOCX",
            Self::Xlsx => "XLSX",
            Self::Pptx => "PPTX",
        }
    }

    pub(crate) fn extensions(self) -> &'static [&'static str] {
        match self {
            Self::Docx => &["docx", "dotx"],
            Self::Xlsx => &["xlsx", "xltx"],
            Self::Pptx => &["pptx", "ppsx", "potx"],
        }
    }
}

/// OpenDocument kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OdfKind {
    Text,
    Spreadsheet,
    Presentation,
}

impl OdfKind {
    pub(crate) fn mime(self) -> &'static str {
        match self {
            Self::Text => "application/vnd.oasis.opendocument.text",
            Self::Spreadsheet => "application/vnd.oasis.opendocument.spreadsheet",
            Self::Presentation => "application/vnd.oasis.opendocument.presentation",
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Text => "ODT",
            Self::Spreadsheet => "ODS",
            Self::Presentation => "ODP",
        }
    }

    pub(crate) fn extensions(self) -> &'static [&'static str] {
        match self {
            Self::Text => &["odt", "ott"],
            Self::Spreadsheet => &["ods", "ots"],
            Self::Presentation => &["odp", "otp"],
        }
    }
}

/// Legacy binary (OLE compound file) document kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OleKind {
    /// Hancom HWP 5.
    Hwp,
    /// Word 97-2003.
    Doc,
    /// Excel 97-2003 (BIFF8).
    Xls,
    /// PowerPoint 97-2003.
    Ppt,
    /// Outlook message (MS-OXMSG).
    Msg,
}

impl OleKind {
    pub(crate) fn mime(self) -> &'static str {
        match self {
            Self::Hwp => "application/x-hwp",
            Self::Doc => "application/msword",
            Self::Xls => "application/vnd.ms-excel",
            Self::Ppt => "application/vnd.ms-powerpoint",
            Self::Msg => "application/vnd.ms-outlook",
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Hwp => "HWP",
            Self::Doc => "DOC",
            Self::Xls => "XLS",
            Self::Ppt => "PPT",
            Self::Msg => "MSG",
        }
    }

    pub(crate) fn extensions(self) -> &'static [&'static str] {
        match self {
            Self::Hwp => &["hwp", "hwt"],
            Self::Doc => &["doc", "dot"],
            Self::Xls => &["xls", "xlt"],
            Self::Ppt => &["ppt", "pps", "pot"],
            Self::Msg => &["msg"],
        }
    }
}

/// HWPX (OWPML, KS X 6101) package MIME type.
pub(crate) const HWPX_MIME: &str = "application/hwp+zip";

/// What a ZIP package is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Package {
    Ooxml(OoxmlKind),
    Odf(OdfKind),
    Hwpx,
}

/// Format family named by a declared MIME type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Family {
    Pdf,
    /// Any ZIP-based package (`application/zip` itself or a specific one).
    Zip,
    Ooxml(OoxmlKind),
    Odf(OdfKind),
    Hwpx,
    /// Any OLE compound file (`application/x-ole-storage`), or a detected
    /// one before its kind is known.
    OleAny,
    Ole(OleKind),
    Rtf,
    Text,
}

fn starts(b: &[u8], m: &[u8]) -> bool {
    b.starts_with(m)
}

/// Detects the format of `b` from its bytes.
pub(crate) fn detect(b: &[u8]) -> Detected {
    let refused = |mime, reason| Detected::Refused { mime, reason };
    // Unambiguous binary signatures first.
    if starts(b, b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
        return Detected::Ole;
    }
    if starts(b, b"\xDB\xA5") && b.len() > 32 {
        return refused(
            "application/msword",
            "Word for Windows 2.0 documents are not supported",
        );
    }
    if starts(b, b"HWP Document File V") {
        return refused(
            "application/x-hwp",
            "HWP 3.x documents are not supported (save them as HWP 5 or HWPX)",
        );
    }
    let archives: [(&[u8], &'static str); 9] = [
        (b"7z\xBC\xAF\x27\x1C", "application/x-7z-compressed"),
        (b"Rar!\x1A\x07", "application/vnd.rar"),
        (b"\x1F\x8B", "application/gzip"),
        (b"BZh", "application/x-bzip2"),
        (b"\xFD7zXZ\x00", "application/x-xz"),
        (b"\x28\xB5\x2F\xFD", "application/zstd"),
        (b"MSCF", "application/vnd.ms-cab-compressed"),
        (b"LZIP", "application/x-lzip"),
        (b"!<arch>\n", "application/x-archive"),
    ];
    for (m, mime) in archives {
        if starts(b, m) {
            return refused(mime, "archives are refused");
        }
    }
    if b.len() > 262 && &b[257..262] == b"ustar" {
        return refused("application/x-tar", "archives are refused");
    }
    let executables: [(&[u8], &'static str); 8] = [
        (b"\x7FELF", "application/x-elf"),
        (b"\xCF\xFA\xED\xFE", "application/x-mach-binary"),
        (b"\xCE\xFA\xED\xFE", "application/x-mach-binary"),
        (b"\xFE\xED\xFA\xCE", "application/x-mach-binary"),
        (b"\xFE\xED\xFA\xCF", "application/x-mach-binary"),
        (b"\xCA\xFE\xBA\xBE", "application/java-vm"),
        (b"\x00asm", "application/wasm"),
        (b"dex\n", "application/vnd.android.dex"),
    ];
    for (m, mime) in executables {
        if starts(b, m) {
            return refused(mime, "executables are refused");
        }
    }
    if starts(b, b"%!PS") || starts(b, b"\xC5\xD0\xD3\xC6") {
        return refused(
            "application/postscript",
            "PostScript / EPS is refused (a program, not a document)",
        );
    }
    if starts(b, b"SQLite format 3\0") {
        return refused("application/vnd.sqlite3", "databases are refused");
    }
    if let Some(t) = crate::sniff::image_type(b) {
        return refused(
            t.mime(),
            "images are inspected as image parts, not as documents",
        );
    }
    if starts(b, b"%PDF-") {
        return Detected::Pdf { offset: 0 };
    }
    if starts(b, b"PK\x03\x04") || starts(b, b"PK\x05\x06") {
        return Detected::Zip;
    }
    if starts(b, b"{\\rtf") {
        return Detected::Rtf;
    }
    // A PDF header after leading junk (viewers accept up to 1024 bytes):
    // only when the file also ends like a PDF.
    let head = &b[..b.len().min(1024)];
    if let Some(off) = crate::sniff::find(head, b"%PDF-") {
        let tail = &b[b.len().saturating_sub(2048)..];
        if crate::sniff::find(tail, b"%%EOF").is_some()
            || crate::sniff::find(tail, b"startxref").is_some()
        {
            return Detected::Pdf { offset: off };
        }
    }
    if let Some(enc) = text_encoding(b) {
        return enc;
    }
    if starts(b, b"MZ") {
        return refused("application/x-msdownload", "executables are refused");
    }
    match crate::sniff::identify_other(b) {
        // Markup in a legacy encoding is text (SVG stays refused).
        Some("text/html" | "application/xml") if super::encoding::looks_like_text(b) => {
            return Detected::Text(TextEncoding::Legacy);
        }
        Some(other) => return refused(other, "not a supported document format"),
        None => {}
    }
    if super::encoding::looks_like_text(b) {
        return Detected::Text(TextEncoding::Legacy);
    }
    refused(
        "application/octet-stream",
        "not a supported document format (PDF, OOXML, ODF, HWP / HWPX, DOC / XLS / PPT, RTF, text)",
    )
}

/// `Some(Text)` for valid UTF-8 (optional BOM) or UTF-16 with BOM,
/// `Some(Refused)` for text with NUL bytes, `None` for binary data.
fn text_encoding(b: &[u8]) -> Option<Detected> {
    let nul = Detected::Refused {
        mime: "text/plain",
        reason: "text containing NUL characters is refused",
    };
    if b.len() >= 2 && (starts(b, b"\xFF\xFE") || starts(b, b"\xFE\xFF")) {
        let le = b[0] == 0xFF;
        let body = &b[2..];
        if !body.len().is_multiple_of(2) {
            return None;
        }
        let units = body.as_chunks::<2>().0.iter().map(|c| {
            if le {
                u16::from_le_bytes([c[0], c[1]])
            } else {
                u16::from_be_bytes([c[0], c[1]])
            }
        });
        let mut any_nul = false;
        for r in char::decode_utf16(units) {
            match r {
                Ok('\0') => any_nul = true,
                Ok(_) => {}
                Err(_) => return None,
            }
        }
        if any_nul {
            return Some(nul);
        }
        return Some(Detected::Text(if le {
            TextEncoding::Utf16Le
        } else {
            TextEncoding::Utf16Be
        }));
    }
    let (bom, body) = match b.strip_prefix(b"\xEF\xBB\xBF") {
        Some(rest) => (true, rest),
        None => (false, b),
    };
    if std::str::from_utf8(body).is_err() {
        return None;
    }
    if body.contains(&0) {
        return Some(nul);
    }
    Some(Detected::Text(TextEncoding::Utf8 { bom }))
}

/// Decodes text detected by [`detect`] (Unicode encodings only; legacy
/// text goes through [`super::encoding::decode`]).
pub(crate) fn decode_text(b: &[u8], enc: TextEncoding) -> String {
    match enc {
        TextEncoding::Legacy => String::from_utf8_lossy(b).into_owned(),
        TextEncoding::Utf8 { bom } => {
            let body = if bom { &b[3..] } else { b };
            String::from_utf8_lossy(body).into_owned()
        }
        TextEncoding::Utf16Le | TextEncoding::Utf16Be => {
            let le = enc == TextEncoding::Utf16Le;
            let units = b[2..].as_chunks::<2>().0.iter().map(|c| {
                if le {
                    u16::from_le_bytes([c[0], c[1]])
                } else {
                    u16::from_be_bytes([c[0], c[1]])
                }
            });
            char::decode_utf16(units)
                .map(|r| r.unwrap_or('\u{FFFD}'))
                .collect()
        }
    }
}

/// The family a (normalised) declared MIME type names. `None` for types
/// that do not name a document format we know (they never match).
fn family(declared: &str) -> Option<Family> {
    use OdfKind as O;
    use OoxmlKind as X;
    Some(match declared {
        "application/pdf" | "application/x-pdf" | "application/acrobat" => Family::Pdf,
        "application/zip" | "application/x-zip-compressed" | "application/x-zip" => Family::Zip,
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        | "application/vnd.openxmlformats-officedocument.wordprocessingml.template" => {
            Family::Ooxml(X::Docx)
        }
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        | "application/vnd.openxmlformats-officedocument.spreadsheetml.template" => {
            Family::Ooxml(X::Xlsx)
        }
        "application/vnd.openxmlformats-officedocument.presentationml.presentation"
        | "application/vnd.openxmlformats-officedocument.presentationml.slideshow"
        | "application/vnd.openxmlformats-officedocument.presentationml.template" => {
            Family::Ooxml(X::Pptx)
        }
        "application/vnd.oasis.opendocument.text"
        | "application/vnd.oasis.opendocument.text-template" => Family::Odf(O::Text),
        "application/vnd.oasis.opendocument.spreadsheet"
        | "application/vnd.oasis.opendocument.spreadsheet-template" => Family::Odf(O::Spreadsheet),
        "application/vnd.oasis.opendocument.presentation"
        | "application/vnd.oasis.opendocument.presentation-template" => {
            Family::Odf(O::Presentation)
        }
        "application/rtf" | "text/rtf" | "application/x-rtf" | "text/richtext" => Family::Rtf,
        "application/hwp+zip" | "application/vnd.hancom.hwpx" | "application/haansofthwpx" => {
            Family::Hwpx
        }
        "application/x-hwp"
        | "application/hwp"
        | "application/haansofthwp"
        | "application/vnd.hancom.hwp"
        | "application/x-hwp-v5" => Family::Ole(OleKind::Hwp),
        "application/msword" | "application/vnd.ms-word" | "application/x-msword" => {
            Family::Ole(OleKind::Doc)
        }
        "application/vnd.ms-excel"
        | "application/msexcel"
        | "application/x-msexcel"
        | "application/x-excel"
        | "application/xls" => Family::Ole(OleKind::Xls),
        "application/vnd.ms-powerpoint"
        | "application/mspowerpoint"
        | "application/x-mspowerpoint"
        | "application/powerpoint" => Family::Ole(OleKind::Ppt),
        "application/vnd.ms-outlook" | "application/x-msg" | "application/x-outlook-msg" => {
            Family::Ole(OleKind::Msg)
        }
        "application/x-ole-storage" | "application/x-cfb" | "application/cdfv2" => Family::OleAny,
        // E-mail (RFC 5322) is a text format; the content decides.
        "message/rfc822" | "message/global" => Family::Text,
        d if d.starts_with("text/") => Family::Text,
        "application/json"
        | "application/ld+json"
        | "application/x-ndjson"
        | "application/jsonl"
        | "application/xml"
        | "application/xhtml+xml"
        | "application/javascript"
        | "application/x-javascript"
        | "application/ecmascript"
        | "application/typescript"
        | "application/x-typescript"
        | "application/yaml"
        | "application/x-yaml"
        | "application/toml"
        | "application/x-toml"
        | "application/sql"
        | "application/x-sh"
        | "application/x-shellscript"
        | "application/x-python"
        | "application/x-httpd-php"
        | "application/csv"
        | "application/graphql"
        | "application/x-tex"
        | "application/x-latex" => Family::Text,
        d if d.ends_with("+json") || d.ends_with("+xml") => Family::Text,
        _ => return None,
    })
}

fn compatible(declared: Family, detected: Family) -> bool {
    match (declared, detected) {
        (a, b) if a == b => true,
        // A specific package declared as plain ZIP is truthful.
        (Family::Zip, Family::Ooxml(_) | Family::Odf(_) | Family::Hwpx | Family::Zip) => true,
        // At ZIP level (before the package is classified) any package
        // type may still match.
        (Family::Ooxml(_) | Family::Odf(_) | Family::Hwpx, Family::Zip) => true,
        // The same for OLE compound files.
        (Family::OleAny, Family::Ole(_)) | (Family::Ole(_), Family::OleAny) => true,
        // RTF is a text format; content decides how it is parsed. Word
        // saves RTF as .doc too (declared application/msword).
        (Family::Text | Family::Ole(OleKind::Doc), Family::Rtf) => true,
        _ => false,
    }
}

/// `Err(MimeMismatch)` when the declared type names another format.
pub(crate) fn check_declared(
    declared: Option<&str>,
    cfg: &DocumentConfig,
    detected: Family,
    detected_mime: &'static str,
) -> Result<(), MediaError> {
    if !cfg.strict_mime {
        return Ok(());
    }
    let Some(d) = declared else {
        return Ok(());
    };
    match family(d) {
        Some(f) if compatible(f, detected) => Ok(()),
        _ => Err(MediaError::MimeMismatch {
            declared: d.chars().take(64).collect(),
            detected: detected_mime,
        }),
    }
}

/// The error for a refused format: a mismatch when the client claimed a
/// supported document type, otherwise "unsupported format".
pub(crate) fn refusal(
    declared: Option<&str>,
    cfg: &DocumentConfig,
    mime: &'static str,
    reason: &'static str,
) -> MediaError {
    // A generic "not a document" result is no evidence of another format.
    let specific = !matches!(mime, "application/octet-stream" | "text/plain");
    if cfg.strict_mime && specific {
        if let Some(d) = declared {
            if family(d).is_some() && d != mime {
                return MediaError::MimeMismatch {
                    declared: d.chars().take(64).collect(),
                    detected: mime,
                };
            }
        }
    }
    MediaError::UnsupportedFormat {
        kind: MediaKind::Document,
        detected: Some(mime),
        reason: reason.into(),
    }
}

pub(crate) fn require_enabled(enabled: bool, what: &'static str) -> Result<(), MediaError> {
    if enabled {
        Ok(())
    } else {
        Err(MediaError::UnsupportedFormat {
            kind: MediaKind::Document,
            detected: None,
            reason: format!("{what} documents are disabled by configuration"),
        })
    }
}

fn unsupported(mime: &'static str, reason: &str) -> MediaError {
    MediaError::UnsupportedFormat {
        kind: MediaKind::Document,
        detected: Some(mime),
        reason: reason.into(),
    }
}

/// Decides what a ZIP package is (OOXML from `[Content_Types].xml` and the
/// main part's content type, ODF from `mimetype`). Macro-enabled and binary
/// OOXML, other OPC packages and plain archives are refused.
pub(crate) fn classify_package(
    archive: &Archive<'_>,
    cx: &mut Ctx<'_>,
) -> Result<Package, MediaError> {
    if let Some(i) = archive.find("mimetype") {
        let m = archive.read(i, cx)?;
        let m = String::from_utf8_lossy(&m).trim().to_ascii_lowercase();
        return match m.as_str() {
            "application/vnd.oasis.opendocument.text"
            | "application/vnd.oasis.opendocument.text-template" => Ok(Package::Odf(OdfKind::Text)),
            "application/vnd.oasis.opendocument.spreadsheet"
            | "application/vnd.oasis.opendocument.spreadsheet-template" => {
                Ok(Package::Odf(OdfKind::Spreadsheet))
            }
            "application/vnd.oasis.opendocument.presentation"
            | "application/vnd.oasis.opendocument.presentation-template" => {
                Ok(Package::Odf(OdfKind::Presentation))
            }
            HWPX_MIME => Ok(Package::Hwpx),
            "application/epub+zip" => Err(unsupported(
                "application/epub+zip",
                "EPUB books are not supported",
            )),
            _ => Err(unsupported(
                "application/zip",
                "this ZIP-based format is not supported",
            )),
        };
    }
    let Some(ct) = archive.find("[Content_Types].xml") else {
        let what = if archive.find("META-INF/MANIFEST.MF").is_some() {
            "Java archives are refused"
        } else {
            "archives are refused"
        };
        return Err(unsupported("application/zip", what));
    };
    let types = super::ooxml::ContentTypes::parse(&archive.read(ct, cx)?, cx)?;
    let main = super::ooxml::main_part(archive, cx)?;
    let main_ct = main
        .as_deref()
        .and_then(|p| types.of(p))
        .unwrap_or_default()
        .to_ascii_lowercase();
    let macro_types = [
        "application/vnd.ms-word.document.macroenabled.main+xml",
        "application/vnd.ms-word.template.macroenabledtemplate.main+xml",
        "application/vnd.ms-excel.sheet.macroenabled.main+xml",
        "application/vnd.ms-excel.template.macroenabled.main+xml",
        "application/vnd.ms-excel.addin.macroenabled.main+xml",
        "application/vnd.ms-excel.sheet.binary.macroenabled.main",
        "application/vnd.ms-powerpoint.presentation.macroenabled.main+xml",
        "application/vnd.ms-powerpoint.slideshow.macroenabled.main+xml",
        "application/vnd.ms-powerpoint.template.macroenabled.main+xml",
        "application/vnd.ms-powerpoint.addin.macroenabled.main+xml",
    ];
    if macro_types.contains(&main_ct.as_str()) {
        cx.signal(
            "doc.ooxml_macro",
            Severity::High,
            "macro-enabled Office document",
        );
        return Err(unsupported(
            "application/vnd.ms-office.macroenabled",
            "macro-enabled Office documents (DOCM, XLSM, XLSB, PPTM, add-ins) are refused",
        ));
    }
    let kind = match main_ct.as_str() {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
        | "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml" => {
            OoxmlKind::Docx
        }
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"
        | "application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml" => {
            OoxmlKind::Xlsx
        }
        "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"
        | "application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml"
        | "application/vnd.openxmlformats-officedocument.presentationml.template.main+xml" => {
            OoxmlKind::Pptx
        }
        _ => {
            return Err(unsupported(
                "application/vnd.openxmlformats-package",
                "this Office Open XML package type is not supported (DOCX, XLSX, PPTX only)",
            ))
        }
    };
    Ok(Package::Ooxml(kind))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detection() {
        assert_eq!(detect(b"%PDF-1.7\n"), Detected::Pdf { offset: 0 });
        assert!(matches!(detect(b"PK\x03\x04rest"), Detected::Zip));
        assert!(matches!(detect(b"{\\rtf1\\ansi hi}"), Detected::Rtf));
        assert!(matches!(
            detect("안녕 hello".as_bytes()),
            Detected::Text(TextEncoding::Utf8 { bom: false })
        ));
        assert!(matches!(
            detect(b"\xFF\xFEh\0i\0"),
            Detected::Text(TextEncoding::Utf16Le)
        ));
        assert!(matches!(
            detect(b"abc\0def"),
            Detected::Refused {
                mime: "text/plain",
                ..
            }
        ));
        assert_eq!(
            detect(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1...."),
            Detected::Ole
        );
        assert!(matches!(
            detect(b"HWP Document File V3.00 \x1a\x01\x02\x03\x04\x05"),
            Detected::Refused {
                mime: "application/x-hwp",
                ..
            }
        ));
        assert!(matches!(
            detect(b"%!PS-Adobe-3.0 EPSF-3.0\n"),
            Detected::Refused {
                mime: "application/postscript",
                ..
            }
        ));
        assert!(matches!(
            detect(b"\xC5\xD0\xD3\xC6\x1e\0\0\0"),
            Detected::Refused {
                mime: "application/postscript",
                ..
            }
        ));
        assert!(matches!(
            detect(b"MZ\x90\0\x03\0\0\0\x04\0\0\0\xff\xff"),
            Detected::Refused {
                mime: "application/x-msdownload",
                ..
            }
        ));
        // Junk before the header, PDF trailer at the end.
        let mut poly = b"<html><script>x</script>".to_vec();
        poly.extend_from_slice(b"%PDF-1.4\n1 0 obj<<>>endobj\nstartxref\n0\n%%EOF\n");
        assert_eq!(detect(&poly), Detected::Pdf { offset: 24 });
        // "%PDF-" mentioned in a text file is text.
        assert!(matches!(
            detect(b"notes about %PDF- headers"),
            Detected::Text(_)
        ));
    }

    #[test]
    fn declared_types() {
        let cfg = DocumentConfig::default();
        assert!(check_declared(
            Some("application/pdf"),
            &cfg,
            Family::Pdf,
            "application/pdf"
        )
        .is_ok());
        assert!(check_declared(None, &cfg, Family::Pdf, "application/pdf").is_ok());
        assert!(check_declared(Some("text/plain"), &cfg, Family::Pdf, "application/pdf").is_err());
        assert!(check_declared(Some("text/markdown"), &cfg, Family::Text, "text/plain").is_ok());
        assert!(check_declared(Some("application/json"), &cfg, Family::Text, "text/plain").is_ok());
        assert!(check_declared(Some("image/png"), &cfg, Family::Text, "text/plain").is_err());
        assert!(check_declared(
            Some("application/zip"),
            &cfg,
            Family::Ooxml(OoxmlKind::Docx),
            "x"
        )
        .is_ok());
        assert!(check_declared(
            Some(OoxmlKind::Xlsx.mime()),
            &cfg,
            Family::Ooxml(OoxmlKind::Docx),
            "x"
        )
        .is_err());
        assert!(matches!(
            refusal(Some("application/pdf"), &cfg, "application/postscript", "r"),
            MediaError::MimeMismatch { .. }
        ));
        assert!(matches!(
            refusal(None, &cfg, "application/postscript", "r"),
            MediaError::UnsupportedFormat { .. }
        ));
    }
}
