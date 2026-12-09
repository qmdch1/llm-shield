//! TIFF and OfficeArt BLIP builders for tests (need the `tiff` and
//! `miniz_oxide` crates of shield-media).
#![allow(dead_code)]

/// A TIFF with one RGB8 page per entry (`(width, height, pixels)`),
/// uncompressed, written by the tiff crate.
pub fn tiff_rgb(pages: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
    let mut out = std::io::Cursor::new(Vec::new());
    {
        let mut enc = tiff::encoder::TiffEncoder::new(&mut out).expect("tiff");
        for (w, h, px) in pages {
            enc.write_image::<tiff::encoder::colortype::RGB8>(*w, *h, px)
                .expect("page");
        }
    }
    out.into_inner()
}

/// A bilevel-looking TIFF page as 8-bit gray.
pub fn tiff_gray(w: u32, h: u32, px: &[u8]) -> Vec<u8> {
    let mut out = std::io::Cursor::new(Vec::new());
    {
        let mut enc = tiff::encoder::TiffEncoder::new(&mut out).expect("tiff");
        enc.write_image::<tiff::encoder::colortype::Gray8>(w, h, px)
            .expect("page");
    }
    out.into_inner()
}

/// An OfficeArt BLIP record (MS-ODRAW) of a metafile: `typ` 0xF01A (EMF)
/// or 0xF01B (WMF), zlib-compressed after an OfficeArtMetafileHeader.
pub fn metafile_blip(typ: u16, data: &[u8]) -> Vec<u8> {
    let z = miniz_oxide::deflate::compress_to_vec_zlib(data, 6);
    let inst: u16 = if typ == 0xF01A { 0x3D4 } else { 0x216 };
    let mut body = vec![0x11u8; 16]; // UID
    body.extend_from_slice(&(data.len() as u32).to_le_bytes());
    body.extend_from_slice(&[0u8; 16]); // rcBounds
    body.extend_from_slice(&[0u8; 8]); // ptSize
    body.extend_from_slice(&(z.len() as u32).to_le_bytes());
    body.push(0); // deflate
    body.push(0xFE);
    body.extend_from_slice(&z);
    let mut rec = (inst << 4).to_le_bytes().to_vec();
    rec.extend_from_slice(&typ.to_le_bytes());
    rec.extend_from_slice(&(body.len() as u32).to_le_bytes());
    rec.extend_from_slice(&body);
    rec
}

/// An OfficeArt BLIP record of a raster picture (`typ` 0xF01F DIB,
/// 0xF029 TIFF, 0xF01E PNG): one UID and a tag byte, then the data.
pub fn raster_blip(typ: u16, data: &[u8]) -> Vec<u8> {
    let inst: u16 = match typ {
        0xF01F => 0x7A8,
        0xF029 => 0x6E4,
        _ => 0x6E0,
    };
    let mut body = vec![0x22u8; 16];
    body.push(0xFF);
    body.extend_from_slice(data);
    let mut rec = (inst << 4).to_le_bytes().to_vec();
    rec.extend_from_slice(&typ.to_le_bytes());
    rec.extend_from_slice(&(body.len() as u32).to_le_bytes());
    rec.extend_from_slice(&body);
    rec
}
