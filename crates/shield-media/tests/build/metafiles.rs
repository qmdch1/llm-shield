//! Hand-built Windows metafiles (MS-EMF, MS-EMFPLUS, MS-WMF) and DIBs for
//! tests. Shared by the unit tests (`#[path]`) and the integration tests.
#![allow(dead_code)]

/// A 24-bit bottom-up DIB (BITMAPINFOHEADER + rows) of RGB8 pixels.
pub fn dib24(w: u32, h: u32, rgb: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut info = Vec::new();
    info.extend_from_slice(&40u32.to_le_bytes());
    info.extend_from_slice(&(w as i32).to_le_bytes());
    info.extend_from_slice(&(h as i32).to_le_bytes());
    info.extend_from_slice(&1u16.to_le_bytes());
    info.extend_from_slice(&24u16.to_le_bytes());
    info.extend_from_slice(&[0u8; 24]);
    let row = (w as usize * 3).next_multiple_of(4);
    let mut bits = vec![0u8; row * h as usize];
    for y in 0..h as usize {
        let dst = (h as usize - 1 - y) * row;
        for x in 0..w as usize {
            let s = (y * w as usize + x) * 3;
            bits[dst + x * 3] = rgb[s + 2];
            bits[dst + x * 3 + 1] = rgb[s + 1];
            bits[dst + x * 3 + 2] = rgb[s];
        }
    }
    (info, bits)
}

/// A packed DIB (info followed by the pixels).
pub fn packed_dib(w: u32, h: u32, rgb: &[u8]) -> Vec<u8> {
    let (mut info, bits) = dib24(w, h, rgb);
    info.extend_from_slice(&bits);
    info
}

/// A BMP file of RGB8 pixels.
pub fn bmp(w: u32, h: u32, rgb: &[u8]) -> Vec<u8> {
    let dib = packed_dib(w, h, rgb);
    let mut out = b"BM".to_vec();
    out.extend_from_slice(&((dib.len() + 14) as u32).to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&54u32.to_le_bytes());
    out.extend_from_slice(&dib);
    out
}

fn pad4(v: &mut Vec<u8>) {
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// An EMF under construction. The reference device is 1920 x 1080 px on
/// 508 x 286 mm (96 dpi); the frame covers `w` x `h` device pixels.
pub struct Emf {
    recs: Vec<u8>,
    n: u32,
    w: i32,
    h: i32,
}

impl Emf {
    pub fn new(w: i32, h: i32) -> Self {
        Self {
            recs: Vec::new(),
            n: 0,
            w,
            h,
        }
    }

    /// Appends a record (`body` after type and size; padded to 4).
    pub fn rec(&mut self, typ: u32, body: &[u8]) -> &mut Self {
        let mut b = body.to_vec();
        pad4(&mut b);
        self.recs.extend_from_slice(&typ.to_le_bytes());
        self.recs
            .extend_from_slice(&((b.len() + 8) as u32).to_le_bytes());
        self.recs.extend_from_slice(&b);
        self.n += 1;
        self
    }

    fn le(v: &[i32]) -> Vec<u8> {
        v.iter().flat_map(|x| x.to_le_bytes()).collect()
    }

    pub fn text_color(&mut self, colorref: u32) -> &mut Self {
        self.rec(24, &colorref.to_le_bytes())
    }

    pub fn bk_color(&mut self, colorref: u32) -> &mut Self {
        self.rec(25, &colorref.to_le_bytes())
    }

    /// 1 = TRANSPARENT, 2 = OPAQUE.
    pub fn bk_mode(&mut self, mode: u32) -> &mut Self {
        self.rec(18, &mode.to_le_bytes())
    }

    pub fn map_mode(&mut self, mode: u32) -> &mut Self {
        self.rec(17, &mode.to_le_bytes())
    }

    pub fn window_ext(&mut self, x: i32, y: i32) -> &mut Self {
        self.rec(9, &Self::le(&[x, y]))
    }

    pub fn viewport_ext(&mut self, x: i32, y: i32) -> &mut Self {
        self.rec(11, &Self::le(&[x, y]))
    }

    /// EMR_EXTCREATEFONTINDIRECTW + EMR_SELECTOBJECT.
    pub fn font(&mut self, ih: u32, height: i32, charset: u8) -> &mut Self {
        let mut b = ih.to_le_bytes().to_vec();
        let mut lf = vec![0u8; 92];
        lf[..4].copy_from_slice(&height.to_le_bytes());
        lf[16..20].copy_from_slice(&400i32.to_le_bytes());
        lf[23] = charset;
        lf[28..28 + 10].copy_from_slice(&utf16("Arial"));
        b.extend_from_slice(&lf);
        self.rec(82, &b);
        self.rec(37, &ih.to_le_bytes())
    }

    /// A solid brush selected (EMR_CREATEBRUSHINDIRECT + EMR_SELECTOBJECT).
    pub fn brush(&mut self, ih: u32, colorref: u32) -> &mut Self {
        let mut b = ih.to_le_bytes().to_vec();
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&colorref.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        self.rec(39, &b);
        self.rec(37, &ih.to_le_bytes())
    }

    /// EMR_RECTANGLE (filled with the selected brush).
    pub fn rectangle(&mut self, l: i32, t: i32, r: i32, b: i32) -> &mut Self {
        self.rec(43, &Self::le(&[l, t, r, b]))
    }

    /// EMR_POLYGON16 with `n` points (a shape, e.g. a glyph outline).
    pub fn polygon16(&mut self, n: u16) -> &mut Self {
        let mut b = Self::le(&[0, 0, 10, 10]);
        b.extend_from_slice(&u32::from(n).to_le_bytes());
        for k in 0..n {
            b.extend_from_slice(&(k as i16).to_le_bytes());
            b.extend_from_slice(&((k * 2) as i16).to_le_bytes());
        }
        self.rec(86, &b)
    }

    fn exttextout(&mut self, typ: u32, x: i32, y: i32, data: &[u8], nchars: usize, opts: u32) {
        let mut b = Self::le(&[0, 0, -1, -1]);
        b.extend_from_slice(&1u32.to_le_bytes()); // GM_COMPATIBLE
        b.extend_from_slice(&0f32.to_le_bytes());
        b.extend_from_slice(&0f32.to_le_bytes());
        b.extend_from_slice(&Self::le(&[x, y]));
        b.extend_from_slice(&(nchars as u32).to_le_bytes());
        b.extend_from_slice(&76u32.to_le_bytes()); // offString
        b.extend_from_slice(&opts.to_le_bytes());
        b.extend_from_slice(&Self::le(&[0, 0, 0, 0]));
        b.extend_from_slice(&0u32.to_le_bytes()); // offDx
        b.extend_from_slice(data);
        self.rec(typ, &b);
    }

    /// EMR_EXTTEXTOUTW at (x, y).
    pub fn text_w(&mut self, x: i32, y: i32, s: &str) -> &mut Self {
        let d = utf16(s);
        let n = d.len() / 2;
        self.exttextout(84, x, y, &d, n, 0);
        self
    }

    /// EMR_EXTTEXTOUTW with ETO_GLYPH_INDEX (glyph ids, no characters).
    pub fn glyphs(&mut self, x: i32, y: i32, ids: &[u16]) -> &mut Self {
        let d: Vec<u8> = ids.iter().flat_map(|g| g.to_le_bytes()).collect();
        self.exttextout(84, x, y, &d, ids.len(), 0x10);
        self
    }

    /// EMR_EXTTEXTOUTA (8-bit text in the font's character set).
    pub fn text_a(&mut self, x: i32, y: i32, bytes: &[u8]) -> &mut Self {
        self.exttextout(83, x, y, bytes, bytes.len(), 0);
        self
    }

    /// EMR_POLYTEXTOUTW with one string per entry.
    pub fn polytext_w(&mut self, items: &[(i32, i32, &str)]) -> &mut Self {
        let mut b = Self::le(&[0, 0, -1, -1]);
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&0f32.to_le_bytes());
        b.extend_from_slice(&0f32.to_le_bytes());
        b.extend_from_slice(&(items.len() as u32).to_le_bytes());
        let mut strings = Vec::new();
        let base = 40 + items.len() * 40;
        for &(x, y, s) in items {
            let d = utf16(s);
            b.extend_from_slice(&Self::le(&[x, y]));
            b.extend_from_slice(&((d.len() / 2) as u32).to_le_bytes());
            b.extend_from_slice(&((base + strings.len()) as u32).to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&Self::le(&[0, 0, 0, 0]));
            b.extend_from_slice(&0u32.to_le_bytes());
            strings.extend_from_slice(&d);
            pad4(&mut strings);
        }
        b.extend_from_slice(&strings);
        self.rec(97, &b)
    }

    /// EMR_STRETCHDIBITS drawing `info` + `bits` at (x, y).
    pub fn stretchdibits(&mut self, x: i32, y: i32, info: &[u8], bits: &[u8]) -> &mut Self {
        let w = i32::from_le_bytes(info[4..8].try_into().unwrap());
        let h = i32::from_le_bytes(info[8..12].try_into().unwrap()).abs();
        let mut b = Self::le(&[x, y, x + w, y + h]);
        b.extend_from_slice(&Self::le(&[x, y, 0, 0, w, h]));
        b.extend_from_slice(&80u32.to_le_bytes());
        b.extend_from_slice(&(info.len() as u32).to_le_bytes());
        b.extend_from_slice(&((80 + info.len()) as u32).to_le_bytes());
        b.extend_from_slice(&(bits.len() as u32).to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes()); // DIB_RGB_COLORS
        b.extend_from_slice(&0x00CC_0020u32.to_le_bytes());
        b.extend_from_slice(&Self::le(&[w, h]));
        b.extend_from_slice(info);
        b.extend_from_slice(bits);
        self.rec(81, &b)
    }

    /// EMR_COMMENT holding EMF+ records (each `(type, flags, data)`).
    pub fn emf_plus(&mut self, recs: &[(u16, u16, Vec<u8>)]) -> &mut Self {
        let mut d = 0x2B46_4D45u32.to_le_bytes().to_vec();
        for (t, f, data) in recs {
            let mut data = data.clone();
            pad4(&mut data);
            d.extend_from_slice(&t.to_le_bytes());
            d.extend_from_slice(&f.to_le_bytes());
            d.extend_from_slice(&((12 + data.len()) as u32).to_le_bytes());
            d.extend_from_slice(&(data.len() as u32).to_le_bytes());
            d.extend_from_slice(&data);
        }
        let mut b = (d.len() as u32).to_le_bytes().to_vec();
        b.extend_from_slice(&d);
        self.rec(70, &b)
    }

    /// EMF+ DrawString data with an ARGB colour (use flags 0x8000).
    pub fn plus_draw_string(s: &str, argb: u32) -> Vec<u8> {
        let d = utf16(s);
        let mut b = argb.to_le_bytes().to_vec();
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&((d.len() / 2) as u32).to_le_bytes());
        for v in [10f32, 10.0, 400.0, 40.0] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&d);
        b
    }

    /// The finished EMF (header, records, EOF).
    pub fn finish(&self) -> Vec<u8> {
        let mut eof = Vec::new();
        eof.extend_from_slice(&14u32.to_le_bytes());
        eof.extend_from_slice(&20u32.to_le_bytes());
        eof.extend_from_slice(&0u32.to_le_bytes());
        eof.extend_from_slice(&16u32.to_le_bytes());
        eof.extend_from_slice(&20u32.to_le_bytes());
        let total = 88 + self.recs.len() + eof.len();
        let mut h = Vec::new();
        h.extend_from_slice(&1u32.to_le_bytes());
        h.extend_from_slice(&88u32.to_le_bytes());
        h.extend_from_slice(&Self::le(&[0, 0, self.w - 1, self.h - 1]));
        let fx = self.w * 100 * 508 / 1920;
        let fy = self.h * 100 * 286 / 1080;
        h.extend_from_slice(&Self::le(&[0, 0, fx, fy]));
        h.extend_from_slice(&0x464D_4520u32.to_le_bytes());
        h.extend_from_slice(&0x0001_0000u32.to_le_bytes());
        h.extend_from_slice(&(total as u32).to_le_bytes());
        h.extend_from_slice(&(self.n + 2).to_le_bytes());
        h.extend_from_slice(&16u16.to_le_bytes());
        h.extend_from_slice(&0u16.to_le_bytes());
        h.extend_from_slice(&0u32.to_le_bytes());
        h.extend_from_slice(&0u32.to_le_bytes());
        h.extend_from_slice(&0u32.to_le_bytes());
        h.extend_from_slice(&Self::le(&[1920, 1080, 508, 286]));
        assert_eq!(h.len(), 88);
        h.extend_from_slice(&self.recs);
        h.extend_from_slice(&eof);
        h
    }
}

/// A WMF under construction (placeable header with a `w` x `h` logical
/// bounding box, 1440 units per inch).
pub struct Wmf {
    recs: Vec<u8>,
    objects: u16,
    max: u32,
    bbox: Option<(i16, i16)>,
}

impl Wmf {
    pub fn new(w: i16, h: i16) -> Self {
        Self {
            recs: Vec::new(),
            objects: 0,
            max: 3,
            bbox: Some((w, h)),
        }
    }

    /// Without the placeable header (RTF `\wmetafile`, OLE BLIPs).
    pub fn bare() -> Self {
        Self {
            recs: Vec::new(),
            objects: 0,
            max: 3,
            bbox: None,
        }
    }

    pub fn rec(&mut self, func: u16, params: &[u8]) -> &mut Self {
        let mut p = params.to_vec();
        if p.len() % 2 == 1 {
            p.push(0);
        }
        let words = 3 + p.len() as u32 / 2;
        self.max = self.max.max(words);
        self.recs.extend_from_slice(&words.to_le_bytes());
        self.recs.extend_from_slice(&func.to_le_bytes());
        self.recs.extend_from_slice(&p);
        self
    }

    fn le(v: &[i16]) -> Vec<u8> {
        v.iter().flat_map(|x| x.to_le_bytes()).collect()
    }

    pub fn window(&mut self, x: i16, y: i16, w: i16, h: i16) -> &mut Self {
        self.rec(0x020B, &Self::le(&[y, x]));
        self.rec(0x020C, &Self::le(&[h, w]))
    }

    pub fn text_color(&mut self, colorref: u32) -> &mut Self {
        self.rec(0x0209, &colorref.to_le_bytes())
    }

    pub fn bk_mode(&mut self, mode: u16) -> &mut Self {
        self.rec(0x0102, &mode.to_le_bytes())
    }

    /// META_CREATEFONTINDIRECT + META_SELECTOBJECT (object slots are used
    /// in order; nothing is deleted).
    pub fn font(&mut self, height: i16, charset: u8) -> &mut Self {
        let mut f = Self::le(&[height, 0, 0, 0, 400]);
        f.extend_from_slice(&[0, 0, 0, charset, 0, 0, 0, 0]);
        let mut name = b"Arial".to_vec();
        name.resize(32, 0);
        f.extend_from_slice(&name);
        self.rec(0x02FB, &f);
        let idx = self.objects;
        self.objects += 1;
        self.rec(0x012D, &idx.to_le_bytes())
    }

    /// META_TEXTOUT at (x, y).
    pub fn textout(&mut self, x: i16, y: i16, bytes: &[u8]) -> &mut Self {
        let mut p = (bytes.len() as u16).to_le_bytes().to_vec();
        p.extend_from_slice(bytes);
        if p.len() % 2 == 1 {
            p.push(0);
        }
        p.extend_from_slice(&Self::le(&[y, x]));
        self.rec(0x0521, &p)
    }

    /// META_EXTTEXTOUT at (x, y), no rectangle.
    pub fn exttextout(&mut self, x: i16, y: i16, bytes: &[u8]) -> &mut Self {
        let mut p = Self::le(&[y, x, bytes.len() as i16, 0]);
        p.extend_from_slice(bytes);
        self.rec(0x0A32, &p)
    }

    /// META_STRETCHDIB of a packed DIB.
    pub fn stretchdib(&mut self, dib: &[u8]) -> &mut Self {
        let mut p = 0x00CC_0020u32.to_le_bytes().to_vec();
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(&Self::le(&[10, 10, 0, 0, 10, 10, 0, 0]));
        p.extend_from_slice(dib);
        self.rec(0x0F43, &p)
    }

    /// META_POLYGON with `n` points.
    pub fn polygon(&mut self, n: i16) -> &mut Self {
        let mut p = Self::le(&[n]);
        for k in 0..n {
            p.extend_from_slice(&Self::le(&[k, k * 2]));
        }
        self.rec(0x0324, &p)
    }

    /// META_ESCAPE comments carrying `emf` (WMFC chunks of `chunk` bytes).
    pub fn embedded_emf(&mut self, emf: &[u8], chunk: usize) -> &mut Self {
        let parts: Vec<&[u8]> = emf.chunks(chunk).collect();
        let mut remaining = emf.len();
        for part in &parts {
            remaining -= part.len();
            let mut d = 0x4346_4D57u32.to_le_bytes().to_vec();
            d.extend_from_slice(&1u32.to_le_bytes());
            d.extend_from_slice(&0x0001_0000u32.to_le_bytes());
            d.extend_from_slice(&0u16.to_le_bytes());
            d.extend_from_slice(&0u32.to_le_bytes());
            d.extend_from_slice(&(parts.len() as u32).to_le_bytes());
            d.extend_from_slice(&(part.len() as u32).to_le_bytes());
            d.extend_from_slice(&(remaining as u32).to_le_bytes());
            d.extend_from_slice(&(emf.len() as u32).to_le_bytes());
            d.extend_from_slice(part);
            let mut p = 0x000Fu16.to_le_bytes().to_vec();
            p.extend_from_slice(&(d.len() as u16).to_le_bytes());
            p.extend_from_slice(&d);
            self.rec(0x0626, &p);
        }
        self
    }

    pub fn finish(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some((w, h)) = self.bbox {
            let mut ph = Vec::new();
            ph.extend_from_slice(&0x9AC6_CDD7u32.to_le_bytes());
            ph.extend_from_slice(&0u16.to_le_bytes());
            ph.extend_from_slice(&Self::le(&[0, 0, w, h]));
            ph.extend_from_slice(&1440u16.to_le_bytes());
            ph.extend_from_slice(&0u32.to_le_bytes());
            let sum = ph
                .chunks(2)
                .fold(0u16, |a, c| a ^ u16::from_le_bytes([c[0], c[1]]));
            ph.extend_from_slice(&sum.to_le_bytes());
            out.extend_from_slice(&ph);
        }
        let words = (18 + self.recs.len() + 6) / 2;
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&9u16.to_le_bytes());
        out.extend_from_slice(&0x0300u16.to_le_bytes());
        out.extend_from_slice(&(words as u32).to_le_bytes());
        out.extend_from_slice(&self.objects.max(1).to_le_bytes());
        out.extend_from_slice(&self.max.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&self.recs);
        out.extend_from_slice(&3u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }
}
