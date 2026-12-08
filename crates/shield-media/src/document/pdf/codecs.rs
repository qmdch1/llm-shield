//! Image codecs of scanned pages: JPEG 2000 (`JPXDecode`), JBIG2
//! (`JBIG2Decode`, with `JBIG2Globals`) and CCITT G3 / G4
//! (`CCITTFaxDecode`), decoded by the pure-Rust hayro decoders
//! (`forbid(unsafe_code)`).
//!
//! Every decode is bounded: the stream dictionary's size is checked
//! against the image limits before decoding (and JPEG 2000's own header
//! too), decoders are cancelled at the deadline, JBIG2 gets a memory
//! limit, CCITT output stops at the declared height, and large JPEG 2000
//! images are decoded at a reduced resolution level (at most
//! [`JPX_MAX_PIXELS`]; plenty for OCR). JBIG2 / CCITT produce 1-bit samples
//! in PDF polarity (0 = black unless `BlackIs1`) that go through the
//! ordinary sample conversion (`/Decode`, image masks); JPEG 2000 produces
//! gray / RGB pixels directly.

use std::time::Instant;

use super::lexer::{Dict, Obj};

/// Most pixels a JPEG 2000 image is decoded at (the decoder skips
/// resolution levels above it).
pub(crate) const JPX_MAX_PIXELS: u64 = 16_000_000;

/// Decoded JPEG 2000 pixels.
#[derive(Debug)]
pub(crate) struct Pixels {
    pub width: u32,
    pub height: u32,
    /// 1 (gray) or 3 (RGB) channels, interleaved.
    pub channels: u8,
    pub data: Vec<u8>,
}

fn cancelled(deadline: Instant) -> bool {
    Instant::now() >= deadline
}

/// Decodes a JPEG 2000 codestream / JP2 file. `max` = (width, height,
/// pixels) limits of the source image.
pub(crate) fn jpx(data: &[u8], max: (u32, u32, u64), deadline: Instant) -> Result<Pixels, String> {
    use hayro_jpeg2000::{CancelHandle, ColorSpace, DecodeSettings, DecoderContext, Image};
    let mut settings = DecodeSettings {
        cancel: Some(CancelHandle::new(move || cancelled(deadline))),
        ..DecodeSettings::default()
    };
    let probe = Image::new(data, &settings).map_err(|e| format!("JPX: {e}"))?;
    let (w, h) = (probe.width(), probe.height());
    if w == 0 || h == 0 {
        return Err("JPX: empty image".into());
    }
    if w > max.0 || h > max.1 || u64::from(w) * u64::from(h) > max.2 {
        return Err(format!("JPX image {w}x{h} over the image limits"));
    }
    // Reduced resolution for very large images: halve until it fits.
    let mut k = 0u32;
    while (u64::from(w) >> k) * (u64::from(h) >> k) > JPX_MAX_PIXELS && k < 8 {
        k += 1;
    }
    if k > 0 {
        settings.target_resolution = Some(((w >> k).max(1), (h >> k).max(1)));
    }
    let image = Image::new(data, &settings).map_err(|e| format!("JPX: {e}"))?;
    let cs = image.color_space().clone();
    let alpha = image.has_alpha();
    let mut ctx = DecoderContext::default();
    let decoded = image.decode(&mut ctx).map_err(|e| format!("JPX: {e}"))?;
    let comps = decoded.components().len();
    let plane = decoded
        .components()
        .first()
        .map_or(0, |c| c.samples().len());
    // Size of the decoded resolution level.
    let (dw, dh) = (0..=8u32)
        .map(|s| (w.div_ceil(1 << s), h.div_ceil(1 << s)))
        .find(|&(a, b)| a as usize * b as usize == plane)
        .ok_or_else(|| "JPX: unexpected decoded size".to_string())?;
    let samples = decoded.data_u8().map_err(|_| "JPX: deadline".to_string())?;
    drop(ctx);
    let color = match &cs {
        ColorSpace::Gray => 1,
        ColorSpace::RGB => 3,
        ColorSpace::CMYK => 4,
        ColorSpace::Unknown { num_channels } | ColorSpace::Icc { num_channels, .. } => {
            usize::from(*num_channels)
        }
    };
    if comps == 0 || color == 0 || color + usize::from(alpha) > comps {
        return Err(format!(
            "JPX: {comps} components for {color} colour channels"
        ));
    }
    let n = dw as usize * dh as usize;
    if samples.len() < n * comps {
        return Err("JPX: short sample data".into());
    }
    let (channels, out) = match color {
        1 | 2 => (
            1u8,
            samples.iter().step_by(comps).copied().take(n).collect(),
        ),
        4 => {
            let mut o = Vec::with_capacity(n * 3);
            for p in samples.chunks_exact(comps).take(n) {
                let k = 255 - u16::from(p[3]);
                for c in &p[..3] {
                    o.push(((255 - u16::from(*c)) * k / 255) as u8);
                }
            }
            (3, o)
        }
        _ => {
            let mut o = Vec::with_capacity(n * 3);
            for p in samples.chunks_exact(comps).take(n) {
                o.extend_from_slice(&p[..3]);
            }
            (3, o)
        }
    };
    Ok(Pixels {
        width: dw,
        height: dh,
        channels,
        data: out,
    })
}

/// Decodes an embedded JBIG2 stream to packed 1-bit rows of `w` x `h`
/// (0 = black, as PDF defines the filter output).
pub(crate) fn jbig2(
    data: &[u8],
    globals: Option<&[u8]>,
    (w, h): (u32, u32),
    memory_limit: usize,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    use hayro_jbig2::{CancelHandle, DecodeSettings, Globals, Page};
    let settings = DecodeSettings {
        memory_limit: Some(memory_limit),
        cancel: Some(CancelHandle::new(move || cancelled(deadline))),
        ..DecodeSettings::default()
    };
    let globals = match globals {
        Some(g) => Some(Globals::new(g, &settings).map_err(|e| format!("JBIG2 globals: {e}"))?),
        None => None,
    };
    let page =
        Page::new_embedded(data, globals.as_ref(), &settings).map_err(|e| format!("JBIG2: {e}"))?;
    if u64::from(page.width()) * u64::from(page.height().min(1 << 22))
        > u64::from(w).saturating_mul(u64::from(h)).saturating_mul(4)
    {
        return Err(format!(
            "JBIG2 page {}x{} larger than the image {w}x{h}",
            page.width(),
            page.height()
        ));
    }
    let bitmap = page.decode().map_err(|e| format!("JBIG2: {e}"))?;
    let row_bytes = (w as usize).div_ceil(8);
    // Rows the decoder did not produce stay white (1 bits).
    let mut out = vec![0xFFu8; row_bytes * h as usize];
    for (y, row) in bitmap.rows().take(h as usize).enumerate() {
        let dst = &mut out[y * row_bytes..(y + 1) * row_bytes];
        for (x, byte) in dst.iter_mut().enumerate() {
            // Bits 8x..8x+8 of the row (MSB first, black = 1): invert.
            let word = row.get(x / 4).copied().unwrap_or(0);
            let b = (word >> (24 - 8 * (x % 4))) as u8;
            *byte = !b;
        }
    }
    Ok(out)
}

fn int(p: Option<&Dict>, k: &[u8], default: i64) -> i64 {
    p.and_then(|d| d.get(k))
        .and_then(Obj::as_int)
        .unwrap_or(default)
}

fn flag(p: Option<&Dict>, k: &[u8], default: bool) -> bool {
    match p.and_then(|d| d.get(k)) {
        Some(Obj::Bool(b)) => *b,
        _ => default,
    }
}

/// Decodes CCITT G3 / G4 data to packed 1-bit rows of `w` x `h` in PDF
/// sample polarity (`BlackIs1` false: 0 = black).
pub(crate) fn ccitt(
    data: &[u8],
    parms: Option<&Dict>,
    (w, h): (u32, u32),
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    use hayro_ccitt::{CancelHandle, DecodeSettings, Decoder, EncodingMode};
    let k = int(parms, b"K", 0);
    // Rows are decoded at /Columns and cropped / padded to the image width
    // (like viewers); absurd widths are refused.
    let columns = int(parms, b"Columns", 1728);
    if !(1..=i64::from(w.max(1)) * 4).contains(&columns) {
        return Err(format!("CCITT: Columns {columns} for an image {w} wide"));
    }
    let columns = columns as u32;
    let settings = DecodeSettings {
        columns,
        rows: u32::try_from(int(parms, b"Rows", i64::from(h)).clamp(0, i64::from(h))).unwrap_or(h),
        end_of_block: flag(parms, b"EndOfBlock", true),
        end_of_line: flag(parms, b"EndOfLine", false),
        rows_are_byte_aligned: flag(parms, b"EncodedByteAlign", false),
        encoding: match k {
            k if k < 0 => EncodingMode::Group4,
            0 => EncodingMode::Group3_1D,
            _ => EncodingMode::Group3_2D,
        },
        strict: false,
        cancel: Some(CancelHandle::new(move || cancelled(deadline))),
    };
    let black_is_1 = flag(parms, b"BlackIs1", false);
    struct Sink {
        out: Vec<u8>,
        row_bytes: usize,
        rows: usize,
        max_rows: usize,
        w: u32,
        black_is_1: bool,
    }
    impl Decoder for Sink {
        fn push_row(&mut self, changes: &[u32]) {
            if self.rows >= self.max_rows {
                return;
            }
            let white = if self.black_is_1 { 0u8 } else { 1 };
            let mut row = vec![0u8; self.row_bytes];
            let mut color_white = true;
            let mut x = 0u32;
            let put = |from: u32, to: u32, white_run: bool, row: &mut [u8]| {
                let bit = if white_run { white } else { 1 - white };
                if bit == 0 {
                    return;
                }
                for px in from..to {
                    row[(px / 8) as usize] |= 0x80 >> (px % 8);
                }
            };
            for &c in changes {
                // Changes past the image width (Columns > Width) are cut.
                let c = c.min(self.w);
                if c > x {
                    put(x, c, color_white, &mut row);
                }
                x = x.max(c);
                color_white = !color_white;
            }
            if x < self.w {
                put(x, self.w, color_white, &mut row);
            }
            self.out.extend_from_slice(&row);
            self.rows += 1;
        }
    }
    let row_bytes = (w as usize).div_ceil(8);
    let mut sink = Sink {
        out: Vec::with_capacity(row_bytes * h as usize),
        row_bytes,
        rows: 0,
        max_rows: h as usize,
        w,
        black_is_1,
    };
    if let Err(e) = hayro_ccitt::decode(data, &mut sink, &settings) {
        if cancelled(deadline) || sink.rows == 0 {
            return Err(format!("CCITT: {e}"));
        }
        // Lenient like viewers: keep the rows decoded before the error.
    }
    // Missing rows are white.
    let white_byte = if black_is_1 { 0x00 } else { 0xFF };
    sink.out.resize(row_bytes * h as usize, white_byte);
    Ok(sink.out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn later() -> Instant {
        Instant::now() + Duration::from_secs(30)
    }

    #[test]
    fn ccitt_g4_all_white_and_garbage() {
        // Garbage data must not panic and must not exceed the size.
        let r = ccitt(&[0xFF; 64], None, (1728, 10), later());
        if let Ok(rows) = r {
            assert_eq!(rows.len(), 1728 / 8 * 10);
        }
        let mut d = Dict::default();
        d.0.push((b"K".to_vec(), Obj::Int(-1)));
        d.0.push((b"Columns".to_vec(), Obj::Int(16)));
        let r = ccitt(&[0x00; 8], Some(&d), (16, 4), later());
        if let Ok(rows) = r {
            assert_eq!(rows.len(), 2 * 4);
        }
        // Columns that make no sense for the image width are refused.
        d.0.push((b"Columns".to_vec(), Obj::Int(1000)));
        d.0.remove(1);
        assert!(ccitt(&[0], Some(&d), (32, 4), later()).is_err());
    }

    const G4: &[u8] = include_bytes!("../../../tests/fixtures/en_injection.g4");
    const JP2: &[u8] = include_bytes!("../../../tests/fixtures/en_injection.jp2");

    /// `en_injection.png` scaled 2x and thresholded (1 = black), the
    /// source of the `.g4` fixture (encoded by an independent T.6 encoder).
    fn reference() -> (u32, u32, Vec<bool>) {
        let png = include_bytes!("../../../tests/fixtures/en_injection.png");
        let img = image::load_from_memory(png).expect("png").to_rgb8();
        let (w, h) = img.dimensions();
        let mut out = Vec::new();
        for y in 0..h * 2 {
            for x in 0..w * 2 {
                let p = img.get_pixel(x / 2, y / 2);
                let avg = (u32::from(p[0]) + u32::from(p[1]) + u32::from(p[2])) as f32 / 3.0;
                out.push(avg < 128.0);
            }
        }
        (w * 2, h * 2, out)
    }

    fn black_bits(rows: &[u8], w: u32, h: u32, black_is_0: bool) -> Vec<bool> {
        let rb = (w as usize).div_ceil(8);
        let mut v = Vec::new();
        for y in 0..h as usize {
            for x in 0..w as usize {
                let bit = rows[y * rb + x / 8] >> (7 - x % 8) & 1;
                v.push((bit == 0) == black_is_0);
            }
        }
        v
    }

    fn g4_parms(w: u32) -> Dict {
        let mut d = Dict::default();
        d.0.push((b"K".to_vec(), Obj::Int(-1)));
        d.0.push((b"Columns".to_vec(), Obj::Int(i64::from(w))));
        d
    }

    #[test]
    fn ccitt_g4_fixture_matches_the_source_image() {
        let (w, h, want) = reference();
        let rows = ccitt(G4, Some(&g4_parms(w)), (w, h), later()).expect("g4");
        assert_eq!(black_bits(&rows, w, h, true), want);
        // BlackIs1 flips the sample polarity.
        let mut p = g4_parms(w);
        p.0.push((b"BlackIs1".to_vec(), Obj::Bool(true)));
        let rows = ccitt(G4, Some(&p), (w, h), later()).expect("g4");
        assert_eq!(black_bits(&rows, w, h, false), want);
    }

    /// An embedded JBIG2 stream: page information, an immediate lossless
    /// generic region coded with MMR (= the G4 data), end of page.
    pub(crate) fn jbig2_mmr(w: u32, h: u32, g4: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut seg = |num: u32, kind: u8, data: &[u8]| {
            out.extend_from_slice(&num.to_be_bytes());
            out.push(kind);
            out.push(0); // no referred-to segments
            out.push(1); // page 1
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(data);
        };
        let mut page = Vec::new();
        for v in [w, h, 0, 0] {
            page.extend_from_slice(&v.to_be_bytes());
        }
        page.push(0);
        page.extend_from_slice(&0u16.to_be_bytes());
        seg(0, 48, &page);
        let mut region = Vec::new();
        for v in [w, h, 0, 0] {
            region.extend_from_slice(&v.to_be_bytes());
        }
        region.push(0); // external combination: OR
        region.push(1); // MMR
        region.extend_from_slice(g4);
        seg(1, 39, &region);
        seg(2, 49, &[]);
        out
    }

    #[test]
    fn jbig2_mmr_region_matches_the_source_image() {
        let (w, h, want) = reference();
        let rows = jbig2(&jbig2_mmr(w, h, G4), None, (w, h), 64 << 20, later()).expect("jbig2");
        assert_eq!(black_bits(&rows, w, h, true), want);
        // The memory limit is enforced.
        assert!(jbig2(&jbig2_mmr(w, h, G4), None, (w, h), 1024, later()).is_err());
    }

    #[test]
    fn jpx_fixture_decodes_and_respects_limits() {
        let px = jpx(JP2, (8192, 8192, 40_000_000), later()).expect("jp2");
        assert_eq!((px.width, px.height), (454, 108));
        assert!(px.channels == 1 || px.channels == 3);
        assert_eq!(px.data.len(), 454 * 108 * px.channels as usize);
        // Dark text on a light background survives decoding.
        let dark = px.data.iter().filter(|&&v| v < 100).count();
        assert!(dark > 500 && dark < px.data.len() / 2, "{dark}");
        assert!(jpx(JP2, (400, 8192, 40_000_000), later())
            .unwrap_err()
            .contains("over the image limits"));
        assert!(jpx(JP2, (8192, 8192, 40_000_000), Instant::now()).is_err());
    }

    #[test]
    fn junk_jpx_and_jbig2_are_errors() {
        assert!(jpx(b"\xFF\x4F\xFF\x51junk", (100, 100, 10_000), later()).is_err());
        assert!(jbig2(b"junk", None, (64, 64), 1 << 20, later()).is_err());
        // Deadline already passed.
        assert!(jbig2(b"junk", None, (64, 64), 1 << 20, Instant::now()).is_err());
    }
}
