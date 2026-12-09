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
    /// Windows bitmap (`BM` file header; bare DIBs found in metafiles and
    /// Office pictures are wrapped into one first).
    Bmp,
    /// TIFF / BigTIFF, single or multi-page.
    Tiff,
}

impl ImageType {
    pub fn mime(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Gif => "image/gif",
            Self::Webp => "image/webp",
            Self::Bmp => "image/bmp",
            Self::Tiff => "image/tiff",
        }
    }

    fn extensions(self) -> &'static [&'static str] {
        match self {
            Self::Png => &["png", "apng"],
            Self::Jpeg => &["jpg", "jpeg", "jpe", "jfif"],
            Self::Gif => &["gif"],
            Self::Webp => &["webp"],
            Self::Bmp => &["bmp", "dib"],
            Self::Tiff => &["tif", "tiff"],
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
    } else if is_tiff(b) {
        Some(ImageType::Tiff)
    } else if is_bmp(b) {
        Some(ImageType::Bmp)
    } else {
        None
    }
}

/// TIFF (`II*\0` / `MM\0*`) or BigTIFF (`II+\0` / `MM\0+`) whose first
/// IFD lies inside the file and has at least one entry (a header alone is
/// no image).
fn is_tiff(b: &[u8]) -> bool {
    let be = match b.get(..2) {
        Some(b"II") => false,
        Some(b"MM") => true,
        _ => return false,
    };
    let u16_at = |at: usize| -> Option<u64> {
        let s = b.get(at..at.checked_add(2)?)?;
        let v = [s[0], s[1]];
        Some(u64::from(if be {
            u16::from_be_bytes(v)
        } else {
            u16::from_le_bytes(v)
        }))
    };
    let u32_at = |at: usize| -> Option<u64> {
        let s = b.get(at..at.checked_add(4)?)?;
        let v = [s[0], s[1], s[2], s[3]];
        Some(u64::from(if be {
            u32::from_be_bytes(v)
        } else {
            u32::from_le_bytes(v)
        }))
    };
    let u64_at = |at: usize| -> Option<u64> {
        let v: [u8; 8] = b.get(at..at.checked_add(8)?)?.try_into().ok()?;
        Some(if be {
            u64::from_be_bytes(v)
        } else {
            u64::from_le_bytes(v)
        })
    };
    let fits = |ifd: u64, count_len: u64, entry: u64, count: Option<u64>| -> bool {
        let Some(count) = count.filter(|&c| c >= 1) else {
            return false;
        };
        ifd.checked_add(count_len)
            .and_then(|v| v.checked_add(count.checked_mul(entry)?))
            .is_some_and(|end| end <= b.len() as u64)
    };
    match u16_at(2) {
        Some(42) => {
            let Some(ifd) = u32_at(4).filter(|&o| o >= 8) else {
                return false;
            };
            let at = usize::try_from(ifd).unwrap_or(usize::MAX);
            fits(ifd, 2, 12, u16_at(at))
        }
        Some(43) => {
            if u16_at(4) != Some(8) || u16_at(6) != Some(0) {
                return false;
            }
            let Some(ifd) = u64_at(8).filter(|&o| o >= 16) else {
                return false;
            };
            let at = usize::try_from(ifd).unwrap_or(usize::MAX);
            fits(ifd, 8, 20, u64_at(at))
        }
        _ => false,
    }
}

/// A Windows bitmap file: `BM`, a known DIB header size, a pixel-data
/// offset inside the file, non-zero dimensions, one plane and a valid bit
/// count. `BM` alone would also match text ("BMW ..."), so the header has
/// to be consistent before the bytes count as an image.
fn is_bmp(b: &[u8]) -> bool {
    let le16 = |at: usize| b.get(at..at + 2).map(|s| u16::from_le_bytes([s[0], s[1]]));
    let le32 = |at: usize| {
        b.get(at..at + 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    };
    if !b.starts_with(b"BM") || b.len() < 26 {
        return false;
    }
    let (Some(off), Some(hdr)) = (le32(10), le32(14)) else {
        return false;
    };
    if !matches!(hdr, 12 | 16 | 40 | 52 | 56 | 64 | 108 | 124) {
        return false;
    }
    let off = off as usize;
    if off < 14 + hdr as usize || off >= b.len() {
        return false;
    }
    let (w, h, planes, bits) = if hdr == 12 {
        (
            le16(18).map(u32::from),
            le16(20).map(i64::from),
            le16(22),
            le16(24),
        )
    } else {
        (
            le32(18),
            le32(22).map(|v| i64::from(v as i32)),
            le16(26),
            le16(28),
        )
    };
    matches!(planes, Some(1))
        && w.is_some_and(|w| w != 0 && w <= i32::MAX as u32)
        && h.is_some_and(|h| h != 0)
        && matches!(bits, Some(0 | 1 | 2 | 4 | 8 | 16 | 24 | 32))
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
    if starts(b"fLaC") {
        return Some("audio/flac");
    }
    if starts(b"OggS") {
        return Some("audio/ogg");
    }
    if head.len() >= 12 && &head[4..8] == b"ftyp" {
        return Some(match &head[8..12] {
            b"M4A " | b"M4B " => "audio/mp4",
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
    // ADTS AAC (sync word, layer 0) before the MPEG audio check it would
    // also match.
    if head.len() >= 2 && head[0] == 0xff && head[1] & 0xf6 == 0xf0 {
        return Some("audio/aac");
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
    // Other refused formats, named so the 415 says what was sent.
    const NAMED: &[(&[u8], &str)] = &[
        (b"wOFF", "font/woff"),
        (b"wOF2", "font/woff2"),
        (b"OTTO", "font/otf"),
        (b"MThd", "audio/midi"),
        (b"#!AMR", "audio/amr"),
        (b"\x1a\x45\xdf\xa3", "video/x-matroska"),
        (b"FLV\x01", "video/x-flv"),
        (b"\x04\x22\x4d\x18", "application/x-lz4"),
        (b"\x28\xb5\x2f\xfd", "application/zstd"),
        (b"\xfd7zXZ\0", "application/x-xz"),
        (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed"),
        (b"Rar!\x1a\x07", "application/vnd.rar"),
        (b"\x7fELF", "application/x-elf"),
    ];
    if let Some((_, name)) = NAMED.iter().find(|(m, _)| starts(m)) {
        return Some(name);
    }
    if head.len() >= 4 && head.starts_with(b"BZh") && (b'1'..=b'9').contains(&head[3]) {
        return Some("application/x-bzip2");
    }
    // MPEG transport stream: a sync byte every 188 bytes.
    if head.len() > 376 && head[0] == 0x47 && head[188] == 0x47 && head[376] == 0x47 {
        return Some("video/mp2t");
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
            reason:
                "only PNG, JPEG, GIF, WebP, BMP and TIFF images are accepted (checked by magic bytes)"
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
        "image/x-ms-bmp"
        | "image/x-bmp"
        | "image/x-windows-bmp"
        | "image/ms-bmp"
        | "image/x-dib" => "image/bmp".to_string(),
        "image/tif" | "image/x-tiff" | "image/x-tif" => "image/tiff".to_string(),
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
        // One IFD entry (width) is enough to count as a TIFF.
        let tiff = b"II*\0\x08\0\0\0\x01\0\0\x01\x03\0\x01\0\0\0\x10\0\0\0\0\0\0\0";
        assert_eq!(image_type(tiff), Some(ImageType::Tiff));
        let tiff = b"MM\0*\0\0\0\x08\0\x01\x01\0\0\x03\0\0\0\x01\0\x10\0\0\0\0\0\0";
        assert_eq!(image_type(tiff), Some(ImageType::Tiff));
        // A header without an IFD, an empty IFD, an IFD past the end.
        assert_eq!(image_type(b"II*\0"), None);
        assert_eq!(image_type(b"II*\0\x08\0\0\0\0\0\0\0\0\0\0\0"), None);
        assert_eq!(image_type(b"II*\0\xff\0\0\0\x01\0"), None);
        assert_eq!(image_type(b"II+\0\x08\0\0\0"), None);
    }

    /// A minimal BMP header: 40-byte DIB header, `w` x `h`, 24 bits.
    fn bmp_header(w: i32, h: i32, off: u32, len: usize) -> Vec<u8> {
        let mut b = b"BM".to_vec();
        b.extend_from_slice(&(len as u32).to_le_bytes());
        b.extend_from_slice(&[0; 4]);
        b.extend_from_slice(&off.to_le_bytes());
        b.extend_from_slice(&40u32.to_le_bytes());
        b.extend_from_slice(&w.to_le_bytes());
        b.extend_from_slice(&h.to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&24u16.to_le_bytes());
        b.resize(len, 0);
        b
    }

    #[test]
    fn bmp_needs_a_consistent_header() {
        assert_eq!(image_type(&bmp_header(4, 4, 54, 102)), Some(ImageType::Bmp));
        // Top-down.
        assert_eq!(
            image_type(&bmp_header(4, -4, 54, 102)),
            Some(ImageType::Bmp)
        );
        // Text that starts with "BM".
        assert_eq!(
            image_type(b"BMW is a car maker from Munich, Germany. It builds cars."),
            None
        );
        // Pixel offset past the end, zero width, bad header size.
        assert_eq!(image_type(&bmp_header(4, 4, 500, 102)), None);
        assert_eq!(image_type(&bmp_header(0, 4, 54, 102)), None);
        let mut b = bmp_header(4, 4, 54, 102);
        b[14] = 41;
        assert_eq!(image_type(&b), None);
        assert_eq!(image_type(b"BM"), None);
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
        // Audio sent where an image or document is expected: named.
        assert_eq!(identify_other(b"fLaC\0\0\0\x22"), Some("audio/flac"));
        assert_eq!(identify_other(b"OggS\0\x02\0\0"), Some("audio/ogg"));
        assert_eq!(
            identify_other(b"\0\0\0\x20ftypM4A \0\0\0\0"),
            Some("audio/mp4")
        );
        assert_eq!(identify_other(b"\xff\xf1\x50\x80"), Some("audio/aac"));
        assert_eq!(identify_other(b"\xff\xfb\x90\x64"), Some("audio/mpeg"));
        for (bytes, name) in [
            (&b"wOF2\0\x01\0\0"[..], "font/woff2"),
            (b"MThd\0\0\0\x06", "audio/midi"),
            (b"#!AMR\n", "audio/amr"),
            (b"\x1a\x45\xdf\xa3\x9f\x42\x86\x81", "video/x-matroska"),
            (b"FLV\x01\x05\0\0\0", "video/x-flv"),
            (b"\x04\x22\x4d\x18\x64\x40", "application/x-lz4"),
            (b"7z\xbc\xaf\x27\x1c\0\x04", "application/x-7z-compressed"),
            (b"Rar!\x1a\x07\x01\0", "application/vnd.rar"),
            (b"BZh91AY&SY", "application/x-bzip2"),
            (b"\x7fELF\x02\x01\x01\0", "application/x-elf"),
        ] {
            assert_eq!(identify_other(bytes), Some(name), "{name}");
        }
        let mut ts = vec![0u8; 400];
        ts[0] = 0x47;
        ts[188] = 0x47;
        ts[376] = 0x47;
        assert_eq!(identify_other(&ts), Some("video/mp2t"));
        assert_eq!(identify_other(b"BZh?"), None);
        assert_eq!(identify_other(b"\x01\0\0\0\x6c\0\0\0"), None);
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
        assert_eq!(
            normalize_mime("image/x-ms-bmp").as_deref(),
            Some("image/bmp")
        );
        assert_eq!(
            normalize_mime("image/x-tiff").as_deref(),
            Some("image/tiff")
        );
        assert!(check_declared(Some("image/x-windows-bmp"), ImageType::Bmp).is_ok());
        assert!(check_declared(Some("image/png"), ImageType::Tiff).is_err());
        assert_eq!(extension_mismatch("scan.TIF", ImageType::Tiff), None);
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
