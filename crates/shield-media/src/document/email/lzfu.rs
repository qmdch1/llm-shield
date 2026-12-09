//! Compressed RTF (MS-OXRTFCP), the `PidTagRtfCompressed` body of Outlook
//! messages: a 16-byte header (compressed size, raw size, `LZFu` /
//! `MELA`, CRC) and an LZ77 stream over a 4 KiB ring dictionary preloaded
//! with a fixed RTF prefix. Output is bounded by the raw size the header
//! states and by the caller's budget; malformed input ends with an error,
//! never a panic.

const PREBUF: &[u8; 207] = b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript \\fdecor MS Sans SerifSymbolArialTimes New RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n\\par \\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx";

const LZFU: u32 = 0x7546_5A4C;
const MELA: u32 = 0x414C_454D;

fn le32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Why compressed RTF could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LzfuError {
    Malformed(&'static str),
    /// The raw size exceeds `max`.
    TooLarge(u64),
}

/// Decompresses `b`; at most `max` output bytes.
pub(crate) fn decompress(b: &[u8], max: usize) -> Result<Vec<u8>, LzfuError> {
    let (Some(comp), Some(raw), Some(kind)) = (le32(b, 0), le32(b, 4), le32(b, 8)) else {
        return Err(LzfuError::Malformed("truncated header"));
    };
    let raw = raw as usize;
    if raw > max {
        return Err(LzfuError::TooLarge(raw as u64));
    }
    // COMPSIZE counts the bytes after itself.
    let end = (comp as usize).saturating_add(4).min(b.len());
    match kind {
        MELA => b
            .get(16..16usize.saturating_add(raw))
            .map(<[u8]>::to_vec)
            .ok_or(LzfuError::Malformed(
                "uncompressed data shorter than its size",
            )),
        LZFU => {
            let mut dict = [0u8; 4096];
            dict[..PREBUF.len()].copy_from_slice(PREBUF);
            let mut wpos = PREBUF.len();
            let mut out = Vec::with_capacity(raw.min(1 << 20));
            let mut i = 16usize;
            while i < end {
                let control = b[i];
                i += 1;
                for bit in 0..8 {
                    if i >= end {
                        break;
                    }
                    if control & (1 << bit) == 0 {
                        let c = b[i];
                        i += 1;
                        out.push(c);
                        dict[wpos] = c;
                        wpos = (wpos + 1) % 4096;
                    } else {
                        let (Some(&hi), Some(&lo)) = (b.get(i), b.get(i + 1)) else {
                            return Err(LzfuError::Malformed("truncated reference"));
                        };
                        i += 2;
                        let r = u16::from_be_bytes([hi, lo]);
                        let offset = usize::from(r >> 4);
                        let len = usize::from(r & 0xF) + 2;
                        if offset == wpos {
                            // End marker.
                            return Ok(out);
                        }
                        for k in 0..len {
                            let c = dict[(offset + k) % 4096];
                            out.push(c);
                            dict[wpos] = c;
                            wpos = (wpos + 1) % 4096;
                        }
                    }
                    if out.len() > raw {
                        return Err(LzfuError::Malformed("more data than the stated size"));
                    }
                }
            }
            Err(LzfuError::Malformed("no end marker"))
        }
        _ => Err(LzfuError::Malformed("unknown compression type")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_example_decompresses() {
        // MS-OXRTFCP 3.1.1: "{\rtf1\ansi\ansicpg1252\pard hello world}\r\n".
        let b = [
            0x2d, 0x00, 0x00, 0x00, 0x2b, 0x00, 0x00, 0x00, 0x4c, 0x5a, 0x46, 0x75, 0xf1, 0xc5,
            0xc7, 0xa7, 0x03, 0x00, 0x0a, 0x00, 0x72, 0x63, 0x70, 0x67, 0x31, 0x32, 0x35, 0x42,
            0x32, 0x0a, 0xf3, 0x20, 0x68, 0x65, 0x6c, 0x09, 0x00, 0x20, 0x62, 0x77, 0x05, 0xb0,
            0x6c, 0x64, 0x7d, 0x0a, 0x80, 0x0f, 0xa0,
        ];
        let out = decompress(&b, 1 << 20).expect("lzfu");
        assert_eq!(out, b"{\\rtf1\\ansi\\ansicpg1252\\pard hello world}\r\n");
    }

    #[test]
    fn uncompressed_limits_and_garbage() {
        let mut b = Vec::new();
        b.extend_from_slice(&(12u32 + 5).to_le_bytes());
        b.extend_from_slice(&5u32.to_le_bytes());
        b.extend_from_slice(&MELA.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(b"{\\rtf");
        assert_eq!(decompress(&b, 100).unwrap(), b"{\\rtf");
        assert_eq!(decompress(&b, 4), Err(LzfuError::TooLarge(5)));
        assert!(decompress(&b[..10], 100).is_err());
        // A stream that would expand past its stated size.
        let mut z = Vec::new();
        z.extend_from_slice(&100u32.to_le_bytes());
        z.extend_from_slice(&4u32.to_le_bytes());
        z.extend_from_slice(&LZFU.to_le_bytes());
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(&[0xFF; 40]);
        assert!(decompress(&z, 1 << 20).is_err());
        for n in 0..z.len() {
            let _ = decompress(&z[..n], 1 << 20);
        }
    }
}
