//! CID -> Unicode for CID fonts that carry no ToUnicode CMap.
//!
//! Only Adobe-Korea1 (Korean) is included: macOS (Quartz) and other
//! generators write Korean text as Identity-H CIDs of an Adobe-Korea1 CFF
//! font without a ToUnicode CMap. The table (`cmap/adobe-korea1-ucs.bin`,
//! 37 KB) is Adobe's `UniKS-UTF16-H` CMap inverted by
//! `cmap/gen_korea1.py` (cmap-resources, BSD-3-Clause, see
//! `cmap/LICENSE-adobe-cmap-resources.md`): deflate of
//! `[cid u16][unicode u32][run length u16]` little-endian records.

use std::sync::OnceLock;

static KOREA1: &[u8] = include_bytes!("cmap/adobe-korea1-ucs.bin");

fn korea1_table() -> &'static [(u16, u32, u16)] {
    static TABLE: OnceLock<Vec<(u16, u32, u16)>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let raw = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(KOREA1, 1 << 20)
            .unwrap_or_default();
        raw.as_chunks::<8>()
            .0
            .iter()
            .map(|r| {
                (
                    u16::from_le_bytes([r[0], r[1]]),
                    u32::from_le_bytes([r[2], r[3], r[4], r[5]]),
                    u16::from_le_bytes([r[6], r[7]]),
                )
            })
            .collect()
    })
}

/// Unicode of an Adobe-Korea1 CID.
pub(crate) fn korea1(cid: u32) -> Option<char> {
    let cid = u16::try_from(cid).ok()?;
    let t = korea1_table();
    let i = t.partition_point(|r| r.0 <= cid).checked_sub(1)?;
    let (start, uni, len) = t[i];
    let k = cid - start;
    if k < len {
        char::from_u32(uni + u32::from(k))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn korea1_lookup() {
        assert_eq!(super::korea1(1086), Some('가'));
        assert_eq!(super::korea1(2073), Some('분'));
        assert_eq!(super::korea1(1245), Some('기'));
        assert_eq!(super::korea1(34), Some('A'));
        assert_eq!(super::korea1(0), None);
        assert_eq!(super::korea1(70_000), None);
    }
}
