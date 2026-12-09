//! Device-independent bitmaps (DIBs): the `BITMAPINFO` + pixel data that
//! WMF / EMF records, OLE picture BLIPs, RTF `\dibitmap` groups and HWP
//! pictures carry without the 14-byte `BITMAPFILEHEADER` of a `.bmp` file.
//!
//! [`to_bmp`] wraps a DIB into a BMP file so that it goes through the
//! normal image pipeline (sniffing, header limits, the `image` crate's BMP
//! decoder, normalisation, OCR). Nothing is decoded here; only the header
//! fields needed to place the pixel data are read, all with checked
//! arithmetic.

use std::borrow::Cow;

fn le16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at.checked_add(2)?)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at.checked_add(4)?)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Why a DIB cannot be turned into an image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DibError {
    /// Not a DIB header (size, planes, bit count) or truncated.
    Malformed,
    /// Colour indices into a logical palette (`DIB_PAL_COLORS`): the
    /// colours live in the metafile's palette object, not in the DIB.
    PaletteIndices,
}

impl DibError {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Malformed => "malformed DIB header",
            Self::PaletteIndices => "DIB with palette indices (DIB_PAL_COLORS) cannot be decoded",
        }
    }
}

/// Size in bytes of the colour table and bit masks that follow a DIB
/// header of `hdr` bytes (`info` = the header bytes).
fn table_len(info: &[u8], hdr: usize) -> Option<usize> {
    if hdr == 12 {
        // BITMAPCOREHEADER: RGBTRIPLE palette for <= 8 bits.
        let bits = le16(info, 10)?;
        return Some(if bits <= 8 { 3usize << bits } else { 0 });
    }
    let bits = le16(info, 14)?;
    let compression = le32(info, 16)?;
    let used = le32(info, 32)? as usize;
    let entries = if bits <= 8 {
        let max = 1usize << bits;
        if used == 0 || used > max {
            max
        } else {
            used
        }
    } else {
        used.min(1 << 16)
    };
    // BI_BITFIELDS / BI_ALPHABITFIELDS masks follow a 40-byte header; the
    // larger headers hold them inside.
    let masks = match (hdr, compression) {
        (40, 3) => 12,
        (40, 6) => 16,
        _ => 0,
    };
    entries.checked_mul(4)?.checked_add(masks)
}

fn header_ok(info: &[u8]) -> Option<usize> {
    let hdr = le32(info, 0)? as usize;
    if !matches!(hdr, 12 | 16 | 40 | 52 | 56 | 64 | 108 | 124) {
        return None;
    }
    let (planes, bits) = if hdr == 12 {
        (le16(info, 8)?, le16(info, 10)?)
    } else {
        (le16(info, 12)?, le16(info, 14)?)
    };
    if planes != 1 || !matches!(bits, 0 | 1 | 2 | 4 | 8 | 16 | 24 | 32) {
        return None;
    }
    (info.len() >= hdr).then_some(hdr)
}

/// An embedded JPEG / PNG stream of a `BI_JPEG` (4) / `BI_PNG` (5) DIB.
fn embedded_stream<'a>(info: &[u8], hdr: usize, bits: &'a [u8]) -> Option<&'a [u8]> {
    if hdr < 40 {
        return None;
    }
    match le32(info, 16)? {
        4 | 5 if crate::sniff::image_type(bits).is_some() => Some(bits),
        _ => None,
    }
}

fn file_header(total: usize, offset: usize) -> Option<[u8; 14]> {
    let total = u32::try_from(total).ok()?;
    let offset = u32::try_from(offset).ok()?;
    let mut h = [0u8; 14];
    h[..2].copy_from_slice(b"BM");
    h[2..6].copy_from_slice(&total.to_le_bytes());
    h[10..14].copy_from_slice(&offset.to_le_bytes());
    Some(h)
}

/// A packed DIB (`BITMAPINFO` immediately followed by the pixels) as a BMP
/// file. `pal_colors`: the record says the colour table holds palette
/// indices (`DIB_PAL_COLORS`).
pub(crate) fn to_bmp(dib: &[u8], pal_colors: bool) -> Result<Cow<'_, [u8]>, DibError> {
    let hdr = header_ok(dib).ok_or(DibError::Malformed)?;
    let table = table_len(dib, hdr).ok_or(DibError::Malformed)?;
    let offset = hdr.checked_add(table).ok_or(DibError::Malformed)?;
    if offset >= dib.len() {
        return Err(DibError::Malformed);
    }
    if let Some(s) = embedded_stream(dib, hdr, &dib[offset..]) {
        return Ok(Cow::Borrowed(s));
    }
    if pal_colors && table > 0 {
        return Err(DibError::PaletteIndices);
    }
    let total = dib.len().checked_add(14).ok_or(DibError::Malformed)?;
    let fh = file_header(total, offset + 14).ok_or(DibError::Malformed)?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&fh);
    out.extend_from_slice(dib);
    Ok(Cow::Owned(out))
}

/// A DIB split in two (EMF bitmap records: `BITMAPINFO` at `offBmi`, the
/// pixels at `offBits`) as a BMP file.
pub(crate) fn split_to_bmp(
    info: &[u8],
    bits: &[u8],
    pal_colors: bool,
) -> Result<Cow<'static, [u8]>, DibError> {
    let hdr = header_ok(info).ok_or(DibError::Malformed)?;
    if bits.is_empty() {
        return Err(DibError::Malformed);
    }
    if let Some(s) = embedded_stream(info, hdr, bits) {
        return Ok(Cow::Owned(s.to_vec()));
    }
    let table = table_len(info, hdr).ok_or(DibError::Malformed)?;
    if pal_colors && table > 0 {
        return Err(DibError::PaletteIndices);
    }
    // The colour table may be shorter than the header implies in a hostile
    // file; the decoder then fails on its own.
    let total = 14usize
        .checked_add(info.len())
        .and_then(|n| n.checked_add(bits.len()))
        .ok_or(DibError::Malformed)?;
    let fh = file_header(total, 14 + info.len()).ok_or(DibError::Malformed)?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&fh);
    out.extend_from_slice(info);
    out.extend_from_slice(bits);
    Ok(Cow::Owned(out))
}

/// Whether `b` starts with a plausible DIB header (used to recognise bare
/// DIBs in HWP `BinData` and OLE BLIPs).
pub(crate) fn looks_like_dib(b: &[u8]) -> bool {
    let Some(hdr) = header_ok(b) else {
        return false;
    };
    let (w, h) = if hdr == 12 {
        (
            u32::from(le16(b, 4).unwrap_or(0)),
            i64::from(le16(b, 6).unwrap_or(0)),
        )
    } else {
        (
            le32(b, 4).unwrap_or(0),
            i64::from(le32(b, 8).unwrap_or(0) as i32),
        )
    };
    w != 0 && w <= i32::MAX as u32 && h != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 2x2 24-bit DIB (rows padded to 4 bytes).
    pub(crate) fn dib24() -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&40u32.to_le_bytes());
        d.extend_from_slice(&2i32.to_le_bytes());
        d.extend_from_slice(&2i32.to_le_bytes());
        d.extend_from_slice(&1u16.to_le_bytes());
        d.extend_from_slice(&24u16.to_le_bytes());
        d.extend_from_slice(&[0u8; 24]);
        d.extend_from_slice(&[0, 0, 255, 255, 255, 255, 0, 0]);
        d.extend_from_slice(&[0, 0, 0, 10, 20, 30, 0, 0]);
        d
    }

    #[test]
    fn packed_dib_becomes_a_decodable_bmp() {
        let d = dib24();
        let bmp = to_bmp(&d, false).expect("bmp");
        assert_eq!(
            crate::sniff::image_type(&bmp),
            Some(crate::sniff::ImageType::Bmp)
        );
        let img = image::load_from_memory(&bmp).expect("decode").to_rgb8();
        assert_eq!(img.dimensions(), (2, 2));
        // Bottom-up: the first stored row is the bottom one (BGR order).
        assert_eq!(img.get_pixel(0, 1).0, [255, 0, 0]);
        assert_eq!(img.get_pixel(1, 0).0, [30, 20, 10]);
    }

    #[test]
    fn split_dib_and_palettes() {
        let d = dib24();
        let bmp = split_to_bmp(&d[..40], &d[40..], false).expect("bmp");
        assert!(image::load_from_memory(&bmp).is_ok());
        // An 8-bit DIB with a colour table of palette indices.
        let mut p = d[..40].to_vec();
        p[14] = 8;
        p.extend_from_slice(&[0u8; 1024]);
        p.extend_from_slice(&[0u8; 8]);
        assert_eq!(to_bmp(&p, true), Err(DibError::PaletteIndices));
        assert!(to_bmp(&p, false).is_ok());
    }

    #[test]
    fn garbage_is_refused_without_panicking() {
        assert_eq!(to_bmp(&[], false), Err(DibError::Malformed));
        assert_eq!(to_bmp(&[40, 0, 0, 0], false), Err(DibError::Malformed));
        let mut d = dib24();
        d[12] = 2; // planes
        assert_eq!(to_bmp(&d, false), Err(DibError::Malformed));
        // Huge clrUsed is capped, then the data is too short.
        let mut d = dib24();
        d[14] = 8;
        d[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(to_bmp(&d, false), Err(DibError::Malformed));
        assert!(!looks_like_dib(b"BMW cars"));
        assert!(looks_like_dib(&dib24()));
        for n in 0..dib24().len() {
            let _ = to_bmp(&dib24()[..n], false);
            let _ = split_to_bmp(&dib24()[..n.min(40)], &dib24()[n.min(40)..], true);
        }
    }
}
