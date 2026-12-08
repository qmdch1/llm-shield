//! Magic-byte sniffing. Only the content decides the format: the declared
//! MIME type and the file name are compared against it, never trusted.

use crate::{MediaError, MediaKind};

/// Accepted image formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImageType {
    Png,
    Jpeg,
    Gif,
    Webp,
}

impl ImageType {
    pub fn mime(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Gif => "image/gif",
            Self::Webp => "image/webp",
        }
    }

    fn extensions(self) -> &'static [&'static str] {
        match self {
            Self::Png => &["png", "apng"],
            Self::Jpeg => &["jpg", "jpeg", "jpe", "jfif"],
            Self::Gif => &["gif"],
            Self::Webp => &["webp"],
        }
    }
}

/// The accepted image type of `b`, by magic bytes only.
pub fn image_type(b: &[u8]) -> Option<ImageType> {
    if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(ImageType::Png)
    } else if b.starts_with(b"\xff\xd8\xff") {
        Some(ImageType::Jpeg)
    } else if b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a") {
        Some(ImageType::Gif)
    } else if b.len() >= 16
        && b.starts_with(b"RIFF")
        && &b[8..12] == b"WEBP"
        && matches!(&b[12..16], b"VP8 " | b"VP8L" | b"VP8X")
    {
        Some(ImageType::Webp)
    } else {
        None
    }
}

/// Best-effort name of a format that is *not* accepted, for error messages
/// and events. Covers the formats that image decoders are commonly attacked
/// through (SVG scripts, EPS/PostScript, TIFF, ...).
pub fn identify_other(b: &[u8]) -> Option<&'static str> {
    let head = &b[..b.len().min(4096)];
    let starts = |m: &[u8]| head.starts_with(m);
    if starts(b"%!PS") || starts(b"\xc5\xd0\xd3\xc6") {
        return Some("application/postscript");
    }
    if starts(b"%PDF-") {
        return Some("application/pdf");
    }
    if starts(b"II*\0") || starts(b"MM\0*") || starts(b"II+\0") || starts(b"MM\0+") {
        return Some("image/tiff");
    }
    if starts(b"BM") && head.len() >= 14 {
        return Some("image/bmp");
    }
    if starts(b"\0\0\x01\0") {
        return Some("image/x-icon");
    }
    if starts(b"\0\0\x02\0") {
        return Some("image/x-cursor");
    }
    if starts(b"8BPS") {
        return Some("image/vnd.adobe.photoshop");
    }
    if starts(b"\xff\x0a") || starts(b"\0\0\0\x0cJXL \r\n\x87\n") {
        return Some("image/jxl");
    }
    if starts(b"\0\0\0\x0cjP  \r\n\x87\n") || starts(b"\xff\x4f\xff\x51") {
        return Some("image/jp2");
    }
    if head.len() >= 12 && &head[4..8] == b"ftyp" {
        return Some(match &head[8..12] {
            b"avif" | b"avis" => "image/avif",
            b"heic" | b"heix" | b"hevc" | b"hevx" | b"mif1" | b"msf1" | b"heim" | b"heis" => {
                "image/heic"
            }
            _ => "video/mp4",
        });
    }
    if starts(b"qoif") {
        return Some("image/qoi");
    }
    if starts(b"DDS ") {
        return Some("image/vnd-ms.dds");
    }
    if starts(b"\x76\x2f\x31\x01") {
        return Some("image/x-exr");
    }
    if starts(b"#?RADIANCE") || starts(b"#?RGBE") {
        return Some("image/vnd.radiance");
    }
    if starts(b"gimp xcf") {
        return Some("image/x-xcf");
    }
    if starts(b"\xd7\xcd\xc6\x9a") || (head.len() >= 44 && &head[40..44] == b" EMF") {
        return Some("image/wmf");
    }
    if starts(b"RIFF") && head.len() >= 12 {
        return Some(match &head[8..12] {
            b"WAVE" => "audio/wav",
            b"AVI " => "video/x-msvideo",
            b"WEBP" => "image/webp (unknown chunk layout)",
            _ => "application/x-riff",
        });
    }
    if starts(b"PK\x03\x04") {
        return Some("application/zip");
    }
    if starts(b"\x1f\x8b") {
        return Some("application/gzip");
    }
    if starts(b"ID3") || (head.len() >= 2 && head[0] == 0xff && head[1] & 0xe0 == 0xe0) {
        return Some("audio/mpeg");
    }
    if head.len() >= 3
        && head[0] == b'P'
        && (b'1'..=b'7').contains(&head[1])
        && head[2].is_ascii_whitespace()
    {
        return Some("image/x-portable-anymap");
    }
    // Text-based formats: skip a UTF-8 BOM and leading whitespace.
    let t = head.strip_prefix(b"\xef\xbb\xbf").unwrap_or(head);
    let t = &t[t
        .iter()
        .position(|c| !c.is_ascii_whitespace())
        .unwrap_or(t.len())..];
    if t.first() == Some(&b'<') {
        let lower: Vec<u8> = t.iter().map(u8::to_ascii_lowercase).collect();
        if find(&lower, b"<svg").is_some() {
            return Some("image/svg+xml");
        }
        if find(&lower, b"<html").is_some() || find(&lower, b"<!doctype html").is_some() {
            return Some("text/html");
        }
        return Some("application/xml");
    }
    None
}

/// Accepts `b` as an image or explains why not.
pub(crate) fn require_image(b: &[u8]) -> Result<ImageType, MediaError> {
    image_type(b).ok_or_else(|| {
        let detected = identify_other(b);
        MediaError::UnsupportedFormat {
            kind: MediaKind::Image,
            detected,
            reason: "only PNG, JPEG, GIF and WebP images are accepted (checked by magic bytes)"
                .into(),
        }
    })
}

/// The declared MIME type, normalised (lower case, no parameters, common
/// aliases folded). `None` for absent or generic types that say nothing
/// (`application/octet-stream`, `image/*`).
pub(crate) fn normalize_mime(declared: &str) -> Option<String> {
    let m = declared
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let m = match m.as_str() {
        "" | "application/octet-stream" | "binary/octet-stream" | "image/*" | "*/*" => return None,
        "image/jpg" | "image/pjpeg" | "image/jpe" => "image/jpeg".to_string(),
        "image/x-png" | "image/apng" | "image/vnd.mozilla.apng" => "image/png".to_string(),
        "image/x-webp" => "image/webp".to_string(),
        _ => m,
    };
    Some(m)
}

/// `Err(MimeMismatch)` when `declared` names a different type than `t`.
pub(crate) fn check_declared(declared: Option<&str>, t: ImageType) -> Result<(), MediaError> {
    let Some(d) = declared.and_then(normalize_mime) else {
        return Ok(());
    };
    if d == t.mime() {
        Ok(())
    } else {
        Err(MediaError::MimeMismatch {
            declared: d.chars().take(64).collect(),
            detected: t.mime(),
        })
    }
}

/// Whether the file name's extension contradicts the sniffed type.
pub(crate) fn extension_mismatch(filename: &str, t: ImageType) -> Option<String> {
    let ext = filename.rsplit_once('.')?.1.to_ascii_lowercase();
    if ext.is_empty() || ext.len() > 8 || t.extensions().contains(&ext.as_str()) {
        None
    } else {
        Some(ext.chars().filter(|c| c.is_ascii_alphanumeric()).collect())
    }
}

/// Position of `needle` in `hay`.
pub(crate) fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepted_magic() {
        assert_eq!(image_type(b"\x89PNG\r\n\x1a\n...."), Some(ImageType::Png));
        assert_eq!(image_type(b"\xff\xd8\xff\xe0"), Some(ImageType::Jpeg));
        assert_eq!(image_type(b"GIF89a.."), Some(ImageType::Gif));
        assert_eq!(
            image_type(b"RIFF\x10\0\0\0WEBPVP8L...."),
            Some(ImageType::Webp)
        );
        assert_eq!(image_type(b"RIFF\x10\0\0\0WEBPJUNK...."), None);
        assert_eq!(image_type(b""), None);
    }

    #[test]
    fn rejected_formats_are_named() {
        assert_eq!(
            identify_other(b"<?xml version=\"1.0\"?><svg xmlns=..."),
            Some("image/svg+xml")
        );
        assert_eq!(
            identify_other(b"\xef\xbb\xbf  <SVG width=1>"),
            Some("image/svg+xml")
        );
        assert_eq!(
            identify_other(b"%!PS-Adobe-3.0 EPSF-3.0"),
            Some("application/postscript")
        );
        assert_eq!(identify_other(b"II*\0\x08\0\0\0"), Some("image/tiff"));
        assert_eq!(identify_other(b"MM\0*\0\0\0\x08"), Some("image/tiff"));
        assert_eq!(
            identify_other(b"BM\x36\0\0\0\0\0\0\0\x36\0\0\0"),
            Some("image/bmp")
        );
        assert_eq!(
            identify_other(b"\0\0\0\x18ftypheic\0\0\0\0"),
            Some("image/heic")
        );
        assert_eq!(identify_other(b"\0\0\x01\0\x01\0"), Some("image/x-icon"));
    }

    #[test]
    fn mime_normalisation() {
        assert_eq!(
            normalize_mime("Image/JPG; q=1").as_deref(),
            Some("image/jpeg")
        );
        assert_eq!(normalize_mime("application/octet-stream"), None);
        assert!(check_declared(Some("image/jpg"), ImageType::Jpeg).is_ok());
        assert!(check_declared(None, ImageType::Png).is_ok());
        assert!(matches!(
            check_declared(Some("image/png"), ImageType::Gif),
            Err(MediaError::MimeMismatch { .. })
        ));
        assert_eq!(extension_mismatch("a.PNG", ImageType::Png), None);
        assert_eq!(
            extension_mismatch("a.svg", ImageType::Png).as_deref(),
            Some("svg")
        );
        assert_eq!(extension_mismatch("noext", ImageType::Png), None);
    }
}
