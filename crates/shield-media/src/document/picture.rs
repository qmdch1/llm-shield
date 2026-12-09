//! Pictures embedded in documents, whatever the container: one entry point
//! ([`inspect`]) used by OOXML, ODF, HWPX (package media), HWP (`BinData`),
//! DOC / XLS / PPT (OfficeArt BLIPs), RTF (`\pict`) and e-mail
//! attachments.
//!
//! * PNG, JPEG, GIF, WebP, BMP and TIFF, and bare DIBs (wrapped into BMP
//!   files), go through the image pipeline and are OCR'd
//!   ([`Ctx::ocr_image`]: per-document picture budget, deadline).
//! * WMF / EMF are read structurally ([`super::metafile`]): their text
//!   records are document text, their bitmaps are OCR'd within the same
//!   budget.
//! * Anything else (PICT, SVM, unknown) cannot be read: like an image that
//!   cannot be OCR'd it is `doc.image_not_inspected` on a document with
//!   other text, and refuses the document when it is its only content.
//!
//! Pictures are never forwarded; only the text read from them is.

use std::borrow::Cow;

use super::{Ctx, ImageOutcome, Section};
use crate::image::dib;
use crate::{MediaError, MediaKind, TextSource};

/// What a picture is.
#[derive(Debug)]
pub(crate) enum Kind<'a> {
    /// An image the image pipeline accepts (a DIB already wrapped).
    Raster(Cow<'a, [u8]>),
    Emf,
    Wmf,
    /// Not readable (the format, for messages).
    Other(&'static str),
}

/// Classifies picture bytes by content.
pub(crate) fn classify(b: &[u8]) -> Kind<'_> {
    if crate::sniff::image_type(b).is_some() {
        return Kind::Raster(Cow::Borrowed(b));
    }
    if super::metafile::is_emf(b) {
        return Kind::Emf;
    }
    if super::metafile::is_wmf(b) {
        return Kind::Wmf;
    }
    if dib::looks_like_dib(b) {
        return match dib::to_bmp(b, false) {
            Ok(bmp) => Kind::Raster(bmp),
            Err(_) => Kind::Other("malformed DIB"),
        };
    }
    if b.starts_with(b"VCLMTF") {
        return Kind::Other("StarView metafile (SVM)");
    }
    Kind::Other(crate::sniff::identify_other(b).unwrap_or("unknown format"))
}

/// Inspects one embedded picture. `mandatory`: the document has no other
/// text (and no picture read so far), so a picture that cannot be read
/// refuses the document. Returns whether any text was read from it.
pub(crate) fn inspect(
    cx: &mut Ctx<'_>,
    data: &[u8],
    location: &str,
    mandatory: bool,
    sections: &mut Vec<Section>,
) -> Result<bool, MediaError> {
    match classify(data) {
        Kind::Raster(img) => match cx.ocr_image(&img, None, location, mandatory)? {
            ImageOutcome::Read(r) => {
                super::ooxml::push_ocr_sections(sections, location, &r, "");
                Ok(true)
            }
            ImageOutcome::Skipped(why) => {
                cx.image_skipped(location, &why);
                Ok(false)
            }
        },
        k @ (Kind::Emf | Kind::Wmf) => {
            let wmf = matches!(k, Kind::Wmf);
            metafile(cx, data, wmf, location, mandatory, sections)
        }
        Kind::Other(what) => {
            if mandatory {
                return Err(cannot_read(location, what));
            }
            cx.image_skipped(location, &format!("{what} pictures are not OCR'd"));
            Ok(false)
        }
    }
}

fn cannot_read(location: &str, why: &str) -> MediaError {
    MediaError::UnsupportedFormat {
        kind: MediaKind::Document,
        detected: None,
        reason: format!(
            "the document has no text and its picture {location} cannot be read ({why})"
        ),
    }
}

fn metafile(
    cx: &mut Ctx<'_>,
    data: &[u8],
    wmf: bool,
    location: &str,
    mandatory: bool,
    sections: &mut Vec<Section>,
) -> Result<bool, MediaError> {
    let label = if wmf { "WMF" } else { "EMF" };
    let m = super::metafile::read(cx, data, wmf, location)?;
    let mut read_any = false;
    if !m.text.trim().is_empty() {
        read_any = true;
        sections.push(Section::text(
            format!("{location} ({label} text)"),
            m.text.clone(),
            TextSource::Embedded {
                page: None,
                part: format!("{location} ({label})"),
            },
        ));
    }
    cx.unmapped += m.glyph_indices;
    for (n, bmp) in m.bitmaps.iter().enumerate() {
        let loc = format!("{location} bitmap {}", n + 1);
        match cx.ocr_image(bmp, None, &loc, mandatory && !read_any)? {
            ImageOutcome::Read(r) => {
                read_any = true;
                super::ooxml::push_ocr_sections(sections, &loc, &r, "");
            }
            ImageOutcome::Skipped(why) => cx.image_skipped(&loc, &why),
        }
    }
    for p in &m.problems {
        cx.image_skipped(location, &format!("{label}: {p}"));
    }
    if !read_any {
        let why = if m.glyph_indices > 0 {
            format!("{label} text drawn as glyph indices only")
        } else if m.drawing {
            format!("{label} draws only shapes / outlines (no text records or bitmaps)")
        } else {
            format!("{label} without text records or bitmaps")
        };
        if mandatory && (m.drawing || m.glyph_indices > 0 || !m.problems.is_empty()) {
            return Err(cannot_read(location, &why));
        }
        if m.drawing || m.glyph_indices > 0 {
            cx.image_skipped(location, &why);
        }
    }
    Ok(read_any)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification() {
        assert!(matches!(
            classify(b"\x89PNG\r\n\x1a\n...."),
            Kind::Raster(_)
        ));
        assert!(matches!(classify(b"VCLMTF\x01\x00"), Kind::Other(_)));
        assert!(matches!(
            classify(b"random bytes"),
            Kind::Other("unknown format")
        ));
        let mut wmf = vec![1u8, 0, 9, 0, 0, 3];
        wmf.resize(18, 0);
        assert!(matches!(classify(&wmf), Kind::Wmf));
        let mut emf = vec![0u8; 88];
        emf[0] = 1;
        emf[40..44].copy_from_slice(b" EMF");
        assert!(matches!(classify(&emf), Kind::Emf));
    }
}
