//! CID -> Unicode for CID fonts that carry no ToUnicode CMap, and the
//! predefined legacy byte CMaps of the CJK collections.
//!
//! Generators write CJK text as Identity-H/V CIDs of an Adobe-Korea1 /
//! Japan1 / GB1 / CNS1 font without a ToUnicode CMap (macOS Quartz does
//! for Korean). The built-in tables (`cmap/adobe-*.bin`, 97 KB together)
//! are Adobe's `Uni*-UTF16-H` CMaps inverted by `cmap/gen_cid.py`
//! (cmap-resources, BSD-3-Clause, see `cmap/LICENSE-adobe-cmap-resources.md`
//! and NOTICE): zlib of varint runs `[cid gap][zigzag code point delta]
//! [length]`, decoded once on first use.
//!
//! Fonts with a predefined *byte* CMap (`90ms-RKSJ-H`, `GBK-EUC-H`,
//! `ETen-B5-H`, `KSCms-UHC-H`, ...) carry the text in a legacy encoding:
//! those codes are decoded with `encoding_rs` ([`legacy_encoding`]).

use std::sync::OnceLock;

use encoding_rs::Encoding;

/// A character collection with a built-in table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Collection {
    Korea1,
    Japan1,
    Gb1,
    Cns1,
}

impl Collection {
    /// From the `Ordering` of a `CIDSystemInfo`.
    pub(crate) fn from_ordering(o: &[u8]) -> Option<Self> {
        match o {
            b"Korea1" => Some(Self::Korea1),
            b"Japan1" => Some(Self::Japan1),
            b"GB1" => Some(Self::Gb1),
            b"CNS1" => Some(Self::Cns1),
            _ => None,
        }
    }

    fn data(self) -> &'static [u8] {
        match self {
            Self::Korea1 => include_bytes!("cmap/adobe-korea1.bin"),
            Self::Japan1 => include_bytes!("cmap/adobe-japan1.bin"),
            Self::Gb1 => include_bytes!("cmap/adobe-gb1.bin"),
            Self::Cns1 => include_bytes!("cmap/adobe-cns1.bin"),
        }
    }

    fn slot(self) -> &'static OnceLock<Vec<(u16, u32, u16)>> {
        static K: OnceLock<Vec<(u16, u32, u16)>> = OnceLock::new();
        static J: OnceLock<Vec<(u16, u32, u16)>> = OnceLock::new();
        static G: OnceLock<Vec<(u16, u32, u16)>> = OnceLock::new();
        static C: OnceLock<Vec<(u16, u32, u16)>> = OnceLock::new();
        match self {
            Self::Korea1 => &K,
            Self::Japan1 => &J,
            Self::Gb1 => &G,
            Self::Cns1 => &C,
        }
    }

    /// Sorted runs `(first cid, first code point, length)`.
    fn table(self) -> &'static [(u16, u32, u16)] {
        self.slot().get_or_init(|| parse(self.data()))
    }

    /// Unicode of a CID of this collection.
    pub(crate) fn unicode(self, cid: u32) -> Option<char> {
        let cid = u16::try_from(cid).ok()?;
        let t = self.table();
        let i = t.partition_point(|r| r.0 <= cid).checked_sub(1)?;
        let (start, uni, len) = t[i];
        let k = cid - start;
        if k < len {
            char::from_u32(uni + u32::from(k))
        } else {
            None
        }
    }
}

fn parse(data: &[u8]) -> Vec<(u16, u32, u16)> {
    let raw =
        miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(data, 1 << 20).unwrap_or_default();
    let mut it = raw.iter();
    let mut varint = || -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let b = *it.next()?;
            v |= u64::from(b & 0x7F) << shift;
            if b & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    };
    let mut out = Vec::new();
    let (mut prev_end, mut prev_cp) = (0i64, -1i64);
    while let (Some(gap), Some(z), Some(n)) = (varint(), varint(), varint()) {
        let delta = if z & 1 == 0 {
            (z >> 1) as i64
        } else {
            -(((z + 1) >> 1) as i64)
        };
        let cid = prev_end + gap as i64;
        let cp = prev_cp + 1 + delta;
        let (Ok(c), Ok(u), Ok(len)) = (u16::try_from(cid), u32::try_from(cp), u16::try_from(n))
        else {
            break;
        };
        out.push((c, u, len));
        prev_end = cid + n as i64;
        prev_cp = cp + n as i64 - 1;
    }
    out
}

/// Encoding of a predefined CJK byte CMap (ISO 32000-1 table 118), for
/// fonts without ToUnicode. `None` for CMaps that are not byte encodings
/// (Identity, `Uni*`) or have no decoder (`CNS-EUC`, JIS row-cell `H`/`V`).
pub(crate) fn legacy_encoding(cmap: &str) -> Option<&'static Encoding> {
    let base = cmap
        .strip_suffix("-H")
        .or_else(|| cmap.strip_suffix("-V"))
        .unwrap_or(cmap);
    let label: &[u8] = match base {
        "83pv-RKSJ" | "90ms-RKSJ" | "90msp-RKSJ" | "90pv-RKSJ" | "Add-RKSJ" | "Ext-RKSJ" => {
            b"shift_jis"
        }
        "EUC" => b"euc-jp",
        "GB-EUC" | "GBpc-EUC" | "GBT-EUC" | "GBK-EUC" | "GBKp-EUC" => b"gbk",
        "GBK2K" => b"gb18030",
        "B5pc" | "ETen-B5" | "ETenms-B5" | "HKscs-B5" => b"big5",
        "KSC-EUC" | "KSCms-UHC" | "KSCms-UHC-HW" | "KSCpc-EUC" => b"euc-kr",
        _ => return None,
    };
    Encoding::for_label(label)
}

/// Length of the code starting at `s[0]` in `enc` (1..=4).
pub(crate) fn legacy_code_len(enc: &'static Encoding, s: &[u8]) -> usize {
    let b0 = s[0];
    let n = if enc == encoding_rs::SHIFT_JIS {
        if matches!(b0, 0x81..=0x9F | 0xE0..=0xFC) {
            2
        } else {
            1
        }
    } else if enc == encoding_rs::EUC_JP {
        match b0 {
            0x8F => 3,
            0x8E | 0xA1..=0xFE => 2,
            _ => 1,
        }
    } else if enc == encoding_rs::GB18030 && s.get(1).is_some_and(|b| (0x30..=0x39).contains(b)) {
        4
    } else if b0 >= 0x81 {
        2
    } else {
        1
    };
    n.min(s.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collection_lookup() {
        let k = Collection::Korea1;
        assert_eq!(k.unicode(1086), Some('가'));
        assert_eq!(k.unicode(2073), Some('분'));
        assert_eq!(k.unicode(1245), Some('기'));
        assert_eq!(k.unicode(34), Some('A'));
        assert_eq!(k.unicode(0), None);
        assert_eq!(k.unicode(70_000), None);
        assert_eq!(Collection::Japan1.unicode(2073), Some('懇'));
        assert_eq!(Collection::Japan1.unicode(3000), Some('丁'));
        assert_eq!(Collection::Gb1.unicode(1086), Some('闭'));
        assert_eq!(Collection::Cns1.unicode(1086), Some('劫'));
        for c in [Collection::Japan1, Collection::Gb1, Collection::Cns1] {
            assert_eq!(c.unicode(34), Some('A'), "{c:?}");
        }
        // Hiragana / katakana of Japan1 (CIDs 842.. / 925..).
        assert_eq!(Collection::Japan1.unicode(842), Some('ぁ'));
        assert_eq!(Collection::Japan1.unicode(925), Some('ァ'));
    }

    #[test]
    fn legacy_cmaps() {
        assert_eq!(legacy_encoding("90ms-RKSJ-H"), Some(encoding_rs::SHIFT_JIS));
        assert_eq!(legacy_encoding("KSCms-UHC-HW-V"), Some(encoding_rs::EUC_KR));
        assert_eq!(legacy_encoding("GBK2K-H"), Some(encoding_rs::GB18030));
        assert_eq!(legacy_encoding("Identity-H"), None);
        assert_eq!(legacy_encoding("UniJIS-UCS2-H"), None);
        assert_eq!(legacy_code_len(encoding_rs::SHIFT_JIS, b"\xB1x"), 1);
        assert_eq!(legacy_code_len(encoding_rs::SHIFT_JIS, b"\x82\xA0"), 2);
        assert_eq!(
            legacy_code_len(encoding_rs::GB18030, b"\x81\x30\x81\x30"),
            4
        );
        assert_eq!(legacy_code_len(encoding_rs::EUC_KR, b"\xB0"), 1);
    }
}
