//! Fonts: code splitting, ToUnicode CMaps, simple-font encodings
//! (Standard, WinAnsi, MacRoman, Differences via glyph names), CID fonts
//! (Identity-H/V over the built-in Adobe-Korea1 / Japan1 / GB1 / CNS1
//! tables, `Uni*` UCS-2 / UTF-16 / UTF-8 CMaps, legacy byte CMaps such as
//! `90ms-RKSJ-H` / `GBK-EUC-H` / `ETen-B5-H` / `KSCms-UHC-H` via
//! `encoding_rs`) and glyph widths.

use std::collections::HashMap;

use super::lexer::{Dict, Lexer, Obj, Tok};
use super::store::{Content, Store};
use crate::document::Ctx;

const STANDARD_HIGH: [(u8, u16); 54] = [
    (0xA1, 0x00A1),
    (0xA2, 0x00A2),
    (0xA3, 0x00A3),
    (0xA4, 0x2044),
    (0xA5, 0x00A5),
    (0xA6, 0x0192),
    (0xA7, 0x00A7),
    (0xA8, 0x00A4),
    (0xA9, 0x0027),
    (0xAA, 0x201C),
    (0xAB, 0x00AB),
    (0xAC, 0x2039),
    (0xAD, 0x203A),
    (0xAE, 0xFB01),
    (0xAF, 0xFB02),
    (0xB1, 0x2013),
    (0xB2, 0x2020),
    (0xB3, 0x2021),
    (0xB4, 0x00B7),
    (0xB6, 0x00B6),
    (0xB7, 0x2022),
    (0xB8, 0x201A),
    (0xB9, 0x201E),
    (0xBA, 0x201D),
    (0xBB, 0x00BB),
    (0xBC, 0x2026),
    (0xBD, 0x2030),
    (0xBF, 0x00BF),
    (0xC1, 0x0060),
    (0xC2, 0x00B4),
    (0xC3, 0x02C6),
    (0xC4, 0x02DC),
    (0xC5, 0x00AF),
    (0xC6, 0x02D8),
    (0xC7, 0x02D9),
    (0xC8, 0x00A8),
    (0xCA, 0x02DA),
    (0xCB, 0x00B8),
    (0xCD, 0x02DD),
    (0xCE, 0x02DB),
    (0xCF, 0x02C7),
    (0xD0, 0x2014),
    (0xE1, 0x00C6),
    (0xE3, 0x00AA),
    (0xE8, 0x0141),
    (0xE9, 0x00D8),
    (0xEA, 0x0152),
    (0xEB, 0x00BA),
    (0xF1, 0x00E6),
    (0xF5, 0x0131),
    (0xF8, 0x0142),
    (0xF9, 0x00F8),
    (0xFA, 0x0153),
    (0xFB, 0x00DF),
];

const MAC_ROMAN_HIGH: [u16; 128] = [
    0xC4, 0xC5, 0xC7, 0xC9, 0xD1, 0xD6, 0xDC, 0xE1, 0xE0, 0xE2, 0xE4, 0xE3, 0xE5, 0xE7, 0xE9, 0xE8,
    0xEA, 0xEB, 0xED, 0xEC, 0xEE, 0xEF, 0xF1, 0xF3, 0xF2, 0xF4, 0xF6, 0xF5, 0xFA, 0xF9, 0xFB, 0xFC,
    0x2020, 0xB0, 0xA2, 0xA3, 0xA7, 0x2022, 0xB6, 0xDF, 0xAE, 0xA9, 0x2122, 0xB4, 0xA8, 0x2260,
    0xC6, 0xD8, 0x221E, 0xB1, 0x2264, 0x2265, 0xA5, 0xB5, 0x2202, 0x2211, 0x220F, 0x3C0, 0x222B,
    0xAA, 0xBA, 0x3A9, 0xE6, 0xF8, 0xBF, 0xA1, 0xAC, 0x221A, 0x192, 0x2248, 0x2206, 0xAB, 0xBB,
    0x2026, 0xA0, 0xC0, 0xC3, 0xD5, 0x152, 0x153, 0x2013, 0x2014, 0x201C, 0x201D, 0x2018, 0x2019,
    0xF7, 0x25CA, 0xFF, 0x178, 0x2044, 0x20AC, 0x2039, 0x203A, 0xFB01, 0xFB02, 0x2021, 0xB7,
    0x201A, 0x201E, 0x2030, 0xC2, 0xCA, 0xC1, 0xCB, 0xC8, 0xCD, 0xCE, 0xCF, 0xCC, 0xD3, 0xD4,
    0xF8FF, 0xD2, 0xDA, 0xDB, 0xD9, 0x131, 0x2C6, 0x2DC, 0xAF, 0x2D8, 0x2D9, 0x2DA, 0xB8, 0x2DD,
    0x2DB, 0x2C7,
];

const PDFDOC_18: [u16; 8] = [
    0x02D8, 0x02C7, 0x02C6, 0x02D9, 0x02DD, 0x02DB, 0x02DA, 0x02DC,
];
const PDFDOC_80: [u16; 32] = [
    0x2022, 0x2020, 0x2021, 0x2026, 0x2014, 0x2013, 0x0192, 0x2044, 0x2039, 0x203A, 0x2212, 0x2030,
    0x201E, 0x201C, 0x201D, 0x2018, 0x2019, 0x201A, 0x2122, 0xFB01, 0xFB02, 0x0141, 0x0152, 0x0160,
    0x0178, 0x017D, 0x0131, 0x0142, 0x0153, 0x0161, 0x017E, 0xFFFD,
];

/// PDFDocEncoding.
pub(crate) fn pdfdoc(b: u8) -> char {
    let u = match b {
        0x18..=0x1F => PDFDOC_18[usize::from(b - 0x18)],
        0x80..=0x9F => PDFDOC_80[usize::from(b - 0x80)],
        0xA0 => 0x20AC,
        0xAD => 0xFFFD,
        _ => u16::from(b),
    };
    char::from_u32(u32::from(u)).unwrap_or('\u{FFFD}')
}

/// Glyph names (Adobe Glyph List subset: Latin-1, WinAnsi, MacRoman,
/// Standard and common symbols).
const GLYPHS: &[(&str, u16)] = &[
    ("A", 0x41),
    ("AE", 0xC6),
    ("Aacute", 0xC1),
    ("Acircumflex", 0xC2),
    ("Adieresis", 0xC4),
    ("Agrave", 0xC0),
    ("Aring", 0xC5),
    ("Atilde", 0xC3),
    ("B", 0x42),
    ("C", 0x43),
    ("Ccedilla", 0xC7),
    ("D", 0x44),
    ("Delta", 0x2206),
    ("E", 0x45),
    ("Eacute", 0xC9),
    ("Ecircumflex", 0xCA),
    ("Edieresis", 0xCB),
    ("Egrave", 0xC8),
    ("Eth", 0xD0),
    ("Euro", 0x20AC),
    ("F", 0x46),
    ("G", 0x47),
    ("H", 0x48),
    ("I", 0x49),
    ("Iacute", 0xCD),
    ("Icircumflex", 0xCE),
    ("Idieresis", 0xCF),
    ("Igrave", 0xCC),
    ("J", 0x4A),
    ("K", 0x4B),
    ("L", 0x4C),
    ("Lslash", 0x141),
    ("M", 0x4D),
    ("N", 0x4E),
    ("Ntilde", 0xD1),
    ("O", 0x4F),
    ("OE", 0x152),
    ("Oacute", 0xD3),
    ("Ocircumflex", 0xD4),
    ("Odieresis", 0xD6),
    ("Ograve", 0xD2),
    ("Omega", 0x3A9),
    ("Oslash", 0xD8),
    ("Otilde", 0xD5),
    ("P", 0x50),
    ("Q", 0x51),
    ("R", 0x52),
    ("S", 0x53),
    ("Scaron", 0x160),
    ("T", 0x54),
    ("Thorn", 0xDE),
    ("U", 0x55),
    ("Uacute", 0xDA),
    ("Ucircumflex", 0xDB),
    ("Udieresis", 0xDC),
    ("Ugrave", 0xD9),
    ("V", 0x56),
    ("W", 0x57),
    ("X", 0x58),
    ("Y", 0x59),
    ("Yacute", 0xDD),
    ("Ydieresis", 0x178),
    ("Z", 0x5A),
    ("Zcaron", 0x17D),
    ("a", 0x61),
    ("aacute", 0xE1),
    ("acircumflex", 0xE2),
    ("acute", 0xB4),
    ("adieresis", 0xE4),
    ("ae", 0xE6),
    ("agrave", 0xE0),
    ("ampersand", 0x26),
    ("apple", 0xF8FF),
    ("approxequal", 0x2248),
    ("aring", 0xE5),
    ("asciicircum", 0x5E),
    ("asciitilde", 0x7E),
    ("asterisk", 0x2A),
    ("at", 0x40),
    ("atilde", 0xE3),
    ("b", 0x62),
    ("backslash", 0x5C),
    ("bar", 0x7C),
    ("braceleft", 0x7B),
    ("braceright", 0x7D),
    ("bracketleft", 0x5B),
    ("bracketright", 0x5D),
    ("breve", 0x2D8),
    ("brokenbar", 0xA6),
    ("bullet", 0x2022),
    ("c", 0x63),
    ("caron", 0x2C7),
    ("ccedilla", 0xE7),
    ("cedilla", 0xB8),
    ("cent", 0xA2),
    ("circumflex", 0x2C6),
    ("colon", 0x3A),
    ("comma", 0x2C),
    ("copyright", 0xA9),
    ("currency", 0xA4),
    ("d", 0x64),
    ("dagger", 0x2020),
    ("daggerdbl", 0x2021),
    ("degree", 0xB0),
    ("dieresis", 0xA8),
    ("divide", 0xF7),
    ("dollar", 0x24),
    ("dotaccent", 0x2D9),
    ("dotlessi", 0x131),
    ("dotlessj", 0x237),
    ("e", 0x65),
    ("eacute", 0xE9),
    ("ecircumflex", 0xEA),
    ("edieresis", 0xEB),
    ("egrave", 0xE8),
    ("eight", 0x38),
    ("ellipsis", 0x2026),
    ("emdash", 0x2014),
    ("endash", 0x2013),
    ("equal", 0x3D),
    ("eth", 0xF0),
    ("exclam", 0x21),
    ("exclamdown", 0xA1),
    ("f", 0x66),
    ("ff", 0xFB00),
    ("ffi", 0xFB03),
    ("ffl", 0xFB04),
    ("fi", 0xFB01),
    ("five", 0x35),
    ("fl", 0xFB02),
    ("florin", 0x192),
    ("four", 0x34),
    ("fraction", 0x2044),
    ("g", 0x67),
    ("germandbls", 0xDF),
    ("grave", 0x60),
    ("greater", 0x3E),
    ("greaterequal", 0x2265),
    ("guillemotleft", 0xAB),
    ("guillemotright", 0xBB),
    ("guilsinglleft", 0x2039),
    ("guilsinglright", 0x203A),
    ("h", 0x68),
    ("hungarumlaut", 0x2DD),
    ("hyphen", 0x2D),
    ("i", 0x69),
    ("iacute", 0xED),
    ("icircumflex", 0xEE),
    ("idieresis", 0xEF),
    ("igrave", 0xEC),
    ("infinity", 0x221E),
    ("integral", 0x222B),
    ("j", 0x6A),
    ("k", 0x6B),
    ("l", 0x6C),
    ("less", 0x3C),
    ("lessequal", 0x2264),
    ("logicalnot", 0xAC),
    ("lozenge", 0x25CA),
    ("lslash", 0x142),
    ("m", 0x6D),
    ("macron", 0xAF),
    ("minus", 0x2212),
    ("mu", 0xB5),
    ("multiply", 0xD7),
    ("n", 0x6E),
    ("nbspace", 0xA0),
    ("nine", 0x39),
    ("notequal", 0x2260),
    ("ntilde", 0xF1),
    ("numbersign", 0x23),
    ("o", 0x6F),
    ("oacute", 0xF3),
    ("ocircumflex", 0xF4),
    ("odieresis", 0xF6),
    ("oe", 0x153),
    ("ogonek", 0x2DB),
    ("ograve", 0xF2),
    ("one", 0x31),
    ("onehalf", 0xBD),
    ("onequarter", 0xBC),
    ("onesuperior", 0xB9),
    ("ordfeminine", 0xAA),
    ("ordmasculine", 0xBA),
    ("oslash", 0xF8),
    ("otilde", 0xF5),
    ("p", 0x70),
    ("paragraph", 0xB6),
    ("parenleft", 0x28),
    ("parenright", 0x29),
    ("partialdiff", 0x2202),
    ("percent", 0x25),
    ("period", 0x2E),
    ("periodcentered", 0xB7),
    ("perthousand", 0x2030),
    ("pi", 0x3C0),
    ("plus", 0x2B),
    ("plusminus", 0xB1),
    ("product", 0x220F),
    ("q", 0x71),
    ("question", 0x3F),
    ("questiondown", 0xBF),
    ("quotedbl", 0x22),
    ("quotedblbase", 0x201E),
    ("quotedblleft", 0x201C),
    ("quotedblright", 0x201D),
    ("quoteleft", 0x2018),
    ("quoteright", 0x2019),
    ("quotesinglbase", 0x201A),
    ("quotesingle", 0x27),
    ("r", 0x72),
    ("radical", 0x221A),
    ("registered", 0xAE),
    ("ring", 0x2DA),
    ("s", 0x73),
    ("scaron", 0x161),
    ("section", 0xA7),
    ("semicolon", 0x3B),
    ("seven", 0x37),
    ("sfthyphen", 0xAD),
    ("six", 0x36),
    ("slash", 0x2F),
    ("space", 0x20),
    ("sterling", 0xA3),
    ("summation", 0x2211),
    ("t", 0x74),
    ("thorn", 0xFE),
    ("three", 0x33),
    ("threequarters", 0xBE),
    ("threesuperior", 0xB3),
    ("tilde", 0x2DC),
    ("trademark", 0x2122),
    ("two", 0x32),
    ("twosuperior", 0xB2),
    ("u", 0x75),
    ("uacute", 0xFA),
    ("ucircumflex", 0xFB),
    ("udieresis", 0xFC),
    ("ugrave", 0xF9),
    ("underscore", 0x5F),
    ("v", 0x76),
    ("w", 0x77),
    ("x", 0x78),
    ("y", 0x79),
    ("yacute", 0xFD),
    ("ydieresis", 0xFF),
    ("yen", 0xA5),
    ("z", 0x7A),
    ("zcaron", 0x17E),
    ("zero", 0x30),
];

/// Unicode text of a glyph name (`uniXXXX`, `uXXXX[XX]`, ligatures with
/// `_`, suffixes after `.` ignored).
pub(crate) fn glyph_name(name: &[u8]) -> Option<String> {
    let n = std::str::from_utf8(name).ok()?;
    let base = n.split('.').next().unwrap_or(n);
    if base.is_empty() {
        return None;
    }
    if base.contains('_') {
        let parts: Option<Vec<String>> =
            base.split('_').map(|p| glyph_name(p.as_bytes())).collect();
        return parts.map(|p| p.concat());
    }
    if let Ok(i) = GLYPHS.binary_search_by(|(g, _)| (*g).cmp(base)) {
        return char::from_u32(u32::from(GLYPHS[i].1)).map(String::from);
    }
    if let Some(hex) = base.strip_prefix("uni") {
        if hex.len() >= 4 && hex.len() % 4 == 0 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
            let units: Vec<u16> = hex
                .as_bytes()
                .chunks(4)
                .filter_map(|c| u16::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok())
                .collect();
            return Some(
                char::decode_utf16(units)
                    .map(|r| r.unwrap_or('\u{FFFD}'))
                    .collect(),
            );
        }
    }
    if let Some(hex) = base.strip_prefix('u') {
        if (4..=6).contains(&hex.len()) && hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return u32::from_str_radix(hex, 16)
                .ok()
                .and_then(char::from_u32)
                .map(String::from);
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Base {
    Standard,
    WinAnsi,
    MacRoman,
}

fn base_char(base: Base, code: u8) -> Option<char> {
    match base {
        Base::WinAnsi => match code {
            0x81 | 0x8D | 0x8F | 0x90 | 0x9D => None,
            0xA0 => Some(' '),
            0xAD => Some('-'),
            0x20..=0x7E | 0x80..=0xFF => Some(crate::document::rtf::cp1252(code)),
            _ => None,
        },
        Base::MacRoman => match code {
            0x20..=0x7E => Some(char::from(code)),
            0x80..=0xFF => char::from_u32(u32::from(MAC_ROMAN_HIGH[usize::from(code - 0x80)])),
            _ => None,
        },
        Base::Standard => match code {
            0x27 => Some('\u{2019}'),
            0x60 => Some('\u{2018}'),
            0x20..=0x7E => Some(char::from(code)),
            _ => STANDARD_HIGH
                .iter()
                .find(|(c, _)| *c == code)
                .and_then(|(_, u)| char::from_u32(u32::from(*u))),
        },
    }
}

/// Destination of a CMap range.
#[derive(Debug, Clone)]
enum RangeDst {
    /// UTF-16 units; the last unit is incremented across the range.
    Base(Vec<u16>),
    List(Vec<String>),
}

/// A parsed CMap (ToUnicode, or the codespace of an encoding CMap).
#[derive(Debug, Clone, Default)]
pub(crate) struct CMap {
    codespace: Vec<(u8, u32, u32)>,
    chars: HashMap<(u8, u32), String>,
    /// (nbytes, lo, hi, dst), sorted by lo.
    ranges: Vec<(u8, u32, u32, RangeDst)>,
}

fn code_of(b: &[u8]) -> (u8, u32) {
    let n = b.len().min(4);
    (
        n as u8,
        b[..n].iter().fold(0u32, |a, &x| a << 8 | u32::from(x)),
    )
}

fn utf16be(b: &[u8]) -> String {
    if b.len() == 1 {
        return char::from(b[0]).to_string();
    }
    let units = b
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
    char::decode_utf16(units)
        .map(|r| r.unwrap_or('\u{FFFD}'))
        .collect()
}

const MAX_CMAP_ENTRIES: usize = 200_000;

impl CMap {
    pub(crate) fn parse(data: &[u8]) -> Self {
        let mut m = CMap::default();
        let mut lx = Lexer::new(data, 0);
        let mut ops: Vec<Tok<'_>> = Vec::new();
        let mut total = 0usize;
        while let Some(t) = lx.next() {
            match t {
                Tok::Kw(b"endcodespacerange") => {
                    for p in ops.chunks(2) {
                        if let [Tok::Str(lo), Tok::Str(hi)] = p {
                            if !lo.is_empty() && lo.len() == hi.len() && lo.len() <= 4 {
                                let (n, l) = code_of(lo);
                                let (_, h) = code_of(hi);
                                m.codespace.push((n, l, h));
                            }
                        }
                    }
                    ops.clear();
                }
                Tok::Kw(b"endbfchar") => {
                    for p in ops.chunks(2) {
                        if total > MAX_CMAP_ENTRIES {
                            break;
                        }
                        let dst = match p.get(1) {
                            Some(Tok::Str(d)) => utf16be(d),
                            Some(Tok::Name(n)) => glyph_name(n).unwrap_or_default(),
                            _ => continue,
                        };
                        if let Some(Tok::Str(src)) = p.first() {
                            if !src.is_empty() {
                                m.chars.insert(code_of(src), dst);
                                total += 1;
                            }
                        }
                    }
                    ops.clear();
                }
                Tok::Kw(b"endbfrange") => {
                    let mut i = 0;
                    while i + 2 < ops.len() && total <= MAX_CMAP_ENTRIES {
                        let (Tok::Str(lo), Tok::Str(hi)) = (&ops[i], &ops[i + 1]) else {
                            i += 1;
                            continue;
                        };
                        if lo.is_empty() || hi.is_empty() {
                            i += 3;
                            continue;
                        }
                        let (n, l) = code_of(lo);
                        let (_, h) = code_of(hi);
                        let h = h.max(l).min(l.saturating_add(0xFFFF));
                        match &ops[i + 2] {
                            Tok::Str(d) => {
                                let units: Vec<u16> = d
                                    .chunks(2)
                                    .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))
                                    .collect();
                                if !units.is_empty() {
                                    m.ranges.push((n, l, h, RangeDst::Base(units)));
                                    total += 1;
                                }
                                i += 3;
                            }
                            Tok::ArrOpen => {
                                let mut list = Vec::new();
                                let mut j = i + 3;
                                while j < ops.len() {
                                    match &ops[j] {
                                        Tok::Str(d) => list.push(utf16be(d)),
                                        Tok::ArrClose => break,
                                        _ => {}
                                    }
                                    j += 1;
                                }
                                total += list.len();
                                m.ranges.push((n, l, h, RangeDst::List(list)));
                                i = j + 1;
                            }
                            _ => i += 3,
                        }
                    }
                    ops.clear();
                }
                Tok::Kw(b"begincodespacerange" | b"beginbfchar" | b"beginbfrange") => ops.clear(),
                Tok::Kw(_) => ops.clear(),
                other => {
                    if ops.len() < 3 * 100_000 {
                        ops.push(other);
                    }
                }
            }
        }
        m.ranges.sort_by_key(|r| r.1);
        m
    }

    /// Estimated memory held by the map.
    fn cost(&self) -> usize {
        let chars: usize = self
            .chars
            .values()
            .map(|v| 64 + v.capacity())
            .fold(0, usize::saturating_add);
        let ranges: usize = self
            .ranges
            .iter()
            .map(|r| {
                48 + match &r.3 {
                    RangeDst::Base(u) => u.capacity() * 2,
                    RangeDst::List(l) => l.iter().map(|s| 24 + s.capacity()).sum(),
                }
            })
            .fold(0, usize::saturating_add);
        chars
            .saturating_add(ranges)
            .saturating_add(self.codespace.capacity() * 12)
    }

    fn lookup(&self, n: u8, code: u32) -> Option<String> {
        if let Some(s) = self.chars.get(&(n, code)) {
            return Some(s.clone());
        }
        let idx = self.ranges.partition_point(|r| r.1 <= code);
        for r in self.ranges[..idx].iter().rev().take(16) {
            if r.0 == n && (r.1..=r.2).contains(&code) {
                let k = code - r.1;
                return match &r.3 {
                    RangeDst::Base(units) => {
                        let mut u = units.clone();
                        if let Some(last) = u.last_mut() {
                            *last = last.wrapping_add(k as u16);
                        }
                        Some(
                            char::decode_utf16(u)
                                .map(|r| r.unwrap_or('\u{FFFD}'))
                                .collect(),
                        )
                    }
                    RangeDst::List(l) => l.get(k as usize).cloned(),
                };
            }
        }
        None
    }

    fn is_empty(&self) -> bool {
        self.chars.is_empty() && self.ranges.is_empty()
    }
}

#[derive(Debug, Clone)]
enum Split {
    One,
    Two,
    Utf16,
    Utf8,
    Four,
    Codespace(Vec<(u8, u32, u32)>),
    /// A predefined CJK byte CMap: codes are characters of this encoding.
    Legacy(&'static encoding_rs::Encoding),
}

#[derive(Debug, Clone)]
enum Widths {
    Simple {
        first: u32,
        w: Vec<f64>,
        missing: f64,
    },
    Cid {
        dw: f64,
        ranges: Vec<(u32, u32, f64)>,
    },
}

/// A decoded glyph.
#[derive(Debug, Clone)]
pub(crate) struct Glyph {
    pub text: String,
    /// Advance in thousandths of text space.
    pub width: f64,
    /// Single-byte code 32 (word spacing applies).
    pub is_space: bool,
    pub mapped: bool,
}

/// A font, ready to decode strings.
#[derive(Debug, Clone)]
pub(crate) struct Font {
    split: Split,
    to_unicode: Option<CMap>,
    simple: Option<Vec<Option<String>>>,
    /// Codes are Unicode directly (`Uni*` CMaps).
    direct: bool,
    /// Identity-encoded CIDs of a CJK collection with a built-in table
    /// (used when ToUnicode is missing).
    collection: Option<super::cid::Collection>,
    widths: Widths,
    pub vertical: bool,
    /// Glyph-space to text-space scale for widths (Type 3).
    width_scale: f64,
}

impl Font {
    /// A fallback font (Latin-1 codes) for unresolvable font references.
    pub(crate) fn fallback() -> Self {
        Self {
            split: Split::One,
            to_unicode: None,
            simple: Some(
                (0..=255u8)
                    .map(|c| base_char(Base::WinAnsi, c).map(String::from))
                    .collect(),
            ),
            direct: false,
            collection: None,
            widths: Widths::Simple {
                first: 0,
                w: Vec::new(),
                missing: 500.0,
            },
            vertical: false,
            width_scale: 1.0,
        }
    }

    /// Estimated memory held by the font (charged to the document's
    /// parsed-memory budget when it is kept).
    pub(crate) fn cost(&self) -> usize {
        let split = match &self.split {
            Split::Codespace(c) => c.capacity() * 12,
            _ => 0,
        };
        let simple = self.simple.as_ref().map_or(0, |v| {
            v.iter()
                .map(|s| 24 + s.as_ref().map_or(0, String::capacity))
                .sum()
        });
        let widths = match &self.widths {
            Widths::Simple { w, .. } => w.capacity() * 8,
            Widths::Cid { ranges, .. } => ranges.capacity() * 16,
        };
        std::mem::size_of::<Self>()
            + self.to_unicode.as_ref().map_or(0, CMap::cost)
            + split
            + simple
            + widths
    }

    pub(crate) fn load(store: &Store<'_>, d: &Dict, cx: &mut Ctx<'_>) -> Self {
        let subtype = store.get_in(d, b"Subtype").as_name().unwrap_or(b"");
        let to_unicode = match d.get(b"ToUnicode").and_then(|o| store.ref_index(o)) {
            Some(i) => match store.stream(i, cx) {
                Ok(Content::Data(data)) => Some(CMap::parse(&data)).filter(|m| !m.is_empty()),
                _ => None,
            },
            None => None,
        };
        if subtype == b"Type0" {
            return Self::load_type0(store, d, to_unicode, cx);
        }
        // Simple font.
        let enc = store.get_in(d, b"Encoding");
        let builtin = if subtype == b"TrueType" {
            Base::WinAnsi
        } else {
            Base::Standard
        };
        let (base, diffs) = match enc {
            Obj::Name(n) => (base_from(n).unwrap_or(builtin), None),
            Obj::Dict(ed) => (
                store
                    .get_in(ed, b"BaseEncoding")
                    .as_name()
                    .and_then(base_from)
                    .unwrap_or(builtin),
                store
                    .get_in(ed, b"Differences")
                    .as_array()
                    .map(<[Obj]>::to_vec),
            ),
            _ => (builtin, None),
        };
        let mut simple: Vec<Option<String>> = (0..=255u8)
            .map(|c| base_char(base, c).map(String::from))
            .collect();
        if let Some(diffs) = diffs {
            let mut code = 0usize;
            for o in diffs.iter().take(4096) {
                match store.deref(o) {
                    Obj::Int(c) => code = (*c).clamp(0, 255) as usize,
                    Obj::Name(n) => {
                        if code < 256 {
                            simple[code] = glyph_name(n);
                        }
                        code += 1;
                    }
                    _ => {}
                }
            }
        }
        let first = store
            .get_in(d, b"FirstChar")
            .as_int()
            .unwrap_or(0)
            .clamp(0, 255) as u32;
        let w: Vec<f64> = store
            .get_in(d, b"Widths")
            .as_array()
            .map(|a| {
                a.iter()
                    .take(256)
                    .map(|o| store.deref(o).as_f64().unwrap_or(0.0))
                    .collect()
            })
            .unwrap_or_default();
        let missing = store
            .dict(d.get(b"FontDescriptor").unwrap_or(&Obj::Null))
            .and_then(|fd| store.get_in(fd, b"MissingWidth").as_f64())
            .unwrap_or(if w.is_empty() { 500.0 } else { 0.0 });
        let width_scale = if subtype == b"Type3" {
            store
                .get_in(d, b"FontMatrix")
                .as_array()
                .and_then(|m| m.first())
                .and_then(Obj::as_f64)
                .map_or(1.0, |a| (a * 1000.0).abs())
        } else {
            1.0
        };
        Self {
            split: Split::One,
            to_unicode,
            simple: Some(simple),
            direct: false,
            collection: None,
            widths: Widths::Simple { first, w, missing },
            vertical: false,
            width_scale,
        }
    }

    fn load_type0(store: &Store<'_>, d: &Dict, to_unicode: Option<CMap>, cx: &mut Ctx<'_>) -> Self {
        let enc = d.get(b"Encoding").unwrap_or(&Obj::Null);
        let mut vertical = false;
        let mut direct = false;
        let split = match store.deref(enc) {
            Obj::Name(n) => {
                let s = String::from_utf8_lossy(n).to_string();
                vertical = s.ends_with("-V");
                if s.starts_with("Identity") {
                    Split::Two
                } else if s.starts_with("Uni") && s.contains("UCS2") {
                    direct = true;
                    Split::Two
                } else if s.starts_with("Uni") && s.contains("UTF16") {
                    direct = true;
                    Split::Utf16
                } else if s.starts_with("Uni") && s.contains("UTF8") {
                    direct = true;
                    Split::Utf8
                } else if s.starts_with("Uni") && s.contains("UTF32") {
                    direct = true;
                    Split::Four
                } else if let Some(enc) = super::cid::legacy_encoding(&s) {
                    Split::Legacy(enc)
                } else if let Some(cs) = to_unicode.as_ref().filter(|m| !m.codespace.is_empty()) {
                    Split::Codespace(cs.codespace.clone())
                } else {
                    // Predefined CJK byte encodings: 1 byte below 0x80, else 2.
                    Split::Codespace(vec![(1, 0, 0x7F), (2, 0x8000, 0xFFFF)])
                }
            }
            _ => {
                // Embedded encoding CMap stream: its codespace.
                let cs = store
                    .ref_index(enc)
                    .and_then(|i| match store.stream(i, cx) {
                        Ok(Content::Data(data)) => Some(CMap::parse(&data).codespace),
                        _ => None,
                    })
                    .filter(|c| !c.is_empty());
                match cs {
                    Some(c) => Split::Codespace(c),
                    None => Split::Two,
                }
            }
        };
        let desc = store
            .get_in(d, b"DescendantFonts")
            .as_array()
            .and_then(|a| a.first())
            .and_then(|o| store.dict(o).cloned())
            .unwrap_or_default();
        let collection = if matches!(split, Split::Two) && !direct {
            store
                .dict(desc.get(b"CIDSystemInfo").unwrap_or(&Obj::Null))
                .and_then(|si| store.get_in(si, b"Ordering").as_str())
                .and_then(super::cid::Collection::from_ordering)
        } else {
            None
        };
        let dw = store.get_in(&desc, b"DW").as_f64().unwrap_or(1000.0);
        let mut ranges = Vec::new();
        if let Some(w) = store.get_in(&desc, b"W").as_array() {
            let mut i = 0;
            while i < w.len() && ranges.len() < 100_000 {
                let first = store.deref(&w[i]).as_int().unwrap_or(0).max(0) as u32;
                match w.get(i + 1).map(|o| store.deref(o)) {
                    Some(Obj::Array(list)) => {
                        for (k, o) in list.iter().enumerate().take(65_536) {
                            let c = first.saturating_add(k as u32);
                            ranges.push((c, c, store.deref(o).as_f64().unwrap_or(dw)));
                        }
                        i += 2;
                    }
                    Some(last) => {
                        let last = last.as_int().unwrap_or(0).max(0) as u32;
                        let wv = w
                            .get(i + 2)
                            .map(|o| store.deref(o))
                            .and_then(Obj::as_f64)
                            .unwrap_or(dw);
                        ranges.push((first, last.max(first), wv));
                        i += 3;
                    }
                    None => break,
                }
            }
        }
        ranges.sort_by_key(|r| r.0);
        Self {
            split,
            to_unicode,
            simple: None,
            direct,
            collection,
            widths: Widths::Cid { dw, ranges },
            vertical,
            width_scale: 1.0,
        }
    }

    fn width(&self, code: u32) -> f64 {
        let w = match &self.widths {
            Widths::Simple { first, w, missing } => code
                .checked_sub(*first)
                .and_then(|k| w.get(k as usize))
                .copied()
                .filter(|v| *v > 0.0)
                .unwrap_or(*missing),
            Widths::Cid { dw, ranges } => {
                let idx = ranges.partition_point(|r| r.0 <= code);
                ranges[..idx]
                    .iter()
                    .rev()
                    .take(4)
                    .find(|r| code <= r.1)
                    .map_or(*dw, |r| r.2)
            }
        };
        w * self.width_scale
    }

    /// Splits `s` into codes and maps them to Unicode.
    /// Decodes `s` glyph by glyph (nothing is kept per string: a shown
    /// string can be megabytes long).
    pub(crate) fn decode_each(&self, s: &[u8], f: &mut dyn FnMut(Glyph)) {
        let mut i = 0;
        while i < s.len() {
            let n = match &self.split {
                Split::One => 1,
                Split::Two => 2,
                Split::Four => 4,
                Split::Utf16 => {
                    let u = u16::from_be_bytes([s[i], *s.get(i + 1).unwrap_or(&0)]);
                    if (0xD800..0xDC00).contains(&u) {
                        4
                    } else {
                        2
                    }
                }
                Split::Utf8 => match s[i] {
                    0xF0..=0xFF => 4,
                    0xE0..=0xEF => 3,
                    0xC0..=0xDF => 2,
                    _ => 1,
                },
                Split::Legacy(enc) => super::cid::legacy_code_len(enc, &s[i..]),
                Split::Codespace(cs) => {
                    let mut pick = 0;
                    for n in 1..=4usize {
                        if i + n > s.len() {
                            break;
                        }
                        let (nn, code) = code_of(&s[i..i + n]);
                        if cs
                            .iter()
                            .any(|&(k, lo, hi)| k == nn && (lo..=hi).contains(&code))
                        {
                            pick = n;
                            break;
                        }
                    }
                    if pick == 0 {
                        cs.iter()
                            .map(|c| usize::from(c.0))
                            .min()
                            .unwrap_or(1)
                            .max(1)
                    } else {
                        pick
                    }
                }
            };
            let end = (i + n).min(s.len());
            let bytes = &s[i..end];
            let (nb, code) = code_of(bytes);
            i = end;
            let mut text = self.to_unicode.as_ref().and_then(|m| m.lookup(nb, code));
            if text.is_none() {
                if let Some(simple) = &self.simple {
                    text = simple.get(code as usize).cloned().flatten();
                } else if let Some(c) = self.collection {
                    text = c.unicode(code).map(String::from);
                } else if let Split::Legacy(enc) = self.split {
                    text = enc
                        .decode_without_bom_handling_and_without_replacement(bytes)
                        .map(|t| t.into_owned());
                } else if self.direct {
                    text = Some(match &self.split {
                        Split::Utf8 => String::from_utf8_lossy(bytes).into_owned(),
                        Split::Four => char::from_u32(code).map(String::from).unwrap_or_default(),
                        _ => utf16be(bytes),
                    });
                }
            }
            let mapped = text.is_some();
            f(Glyph {
                text: text.unwrap_or_else(|| "\u{FFFD}".to_string()),
                width: self.width(code),
                is_space: nb == 1 && code == 32,
                mapped,
            });
        }
    }
}

fn base_from(n: &[u8]) -> Option<Base> {
    match n {
        b"WinAnsiEncoding" => Some(Base::WinAnsi),
        b"MacRomanEncoding" => Some(Base::MacRoman),
        b"StandardEncoding" | b"MacExpertEncoding" => Some(Base::Standard),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glyph_names_sorted_and_resolved() {
        assert!(
            GLYPHS.windows(2).all(|w| w[0].0 < w[1].0),
            "GLYPHS must be sorted"
        );
        assert_eq!(glyph_name(b"A").as_deref(), Some("A"));
        assert_eq!(glyph_name(b"uniD55C").as_deref(), Some("한"));
        assert_eq!(glyph_name(b"u1F600").as_deref(), Some("😀"));
        assert_eq!(glyph_name(b"f_i").as_deref(), Some("fi"));
        assert_eq!(glyph_name(b"a.sc").as_deref(), Some("a"));
        assert_eq!(glyph_name(b"g123"), None);
    }

    #[test]
    fn cmap() {
        let m = CMap::parse(
            b"begincodespacerange <0000> <FFFF> endcodespacerange\n\
              2 beginbfchar <0001> <D55C> <0002> <AE00> endbfchar\n\
              1 beginbfrange <0010> <0012> <0041> endbfrange\n\
              1 beginbfrange <0020> <0021> [<0058> <00590059>] endbfrange",
        );
        assert_eq!(m.lookup(2, 1).as_deref(), Some("한"));
        assert_eq!(m.lookup(2, 0x11).as_deref(), Some("B"));
        assert_eq!(m.lookup(2, 0x21).as_deref(), Some("YY"));
        assert_eq!(m.lookup(2, 0x30), None);
        // A huge range is clamped, not expanded.
        let m = CMap::parse(b"1 beginbfrange <00000000> <FFFFFFFF> <0041> endbfrange");
        assert_eq!(m.lookup(4, 5).as_deref(), Some("F"));
    }
}
