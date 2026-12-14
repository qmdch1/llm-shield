//! Stream filters (ISO 32000 7.4), every one bounded by an output limit.

use super::lexer::{Dict, Obj};

/// Result of decoding a filter chain.
#[derive(Debug)]
pub(crate) enum Decoded {
    Data(Vec<u8>),
    /// The last filter is an image codec: the bytes are still encoded.
    Image {
        codec: &'static str,
        data: Vec<u8>,
    },
}

#[derive(Debug)]
pub(crate) enum FilterError {
    /// Output would exceed the limit.
    TooLarge,
    /// A filter Shield does not decode (or crypt).
    Unsupported(String),
}

fn params_int(p: Option<&Dict>, k: &[u8], default: i64) -> i64 {
    p.and_then(|d| d.get(k))
        .and_then(Obj::as_int)
        .unwrap_or(default)
}

/// Applies `filters` (names with optional decode parameters) to `data`.
/// Corrupt compressed data yields what could be decoded (lenient, like
/// viewers); `partial` is set then.
pub(crate) fn decode(
    data: &[u8],
    filters: &[(Vec<u8>, Option<Dict>)],
    limit: usize,
    partial: &mut bool,
) -> Result<Decoded, FilterError> {
    if filters.len() > 8 {
        return Err(FilterError::Unsupported("more than 8 filters".into()));
    }
    let mut cur = data.to_vec();
    for (i, (name, parms)) in filters.iter().enumerate() {
        let last = i + 1 == filters.len();
        let p = parms.as_ref();
        cur = match name.as_slice() {
            b"FlateDecode" | b"Fl" => {
                let out = inflate(&cur, limit, partial)?;
                predict(out, p, limit)?
            }
            b"LZWDecode" | b"LZW" => {
                let early = params_int(p, b"EarlyChange", 1) != 0;
                let out = lzw(&cur, early, limit, partial)?;
                predict(out, p, limit)?
            }
            b"ASCIIHexDecode" | b"AHx" => ascii_hex(&cur),
            b"ASCII85Decode" | b"A85" => ascii85(&cur, limit)?,
            b"RunLengthDecode" | b"RL" => run_length(&cur, limit)?,
            b"Crypt" => {
                let n = p.and_then(|d| d.name(b"Name"));
                if n.is_none() || n == Some(b"Identity") {
                    cur
                } else {
                    return Err(FilterError::Unsupported("Crypt filter".into()));
                }
            }
            codec @ (b"DCTDecode" | b"DCT" | b"JPXDecode" | b"JBIG2Decode" | b"CCITTFaxDecode"
            | b"CCF") => {
                let codec = match codec {
                    b"DCTDecode" | b"DCT" => "DCT",
                    b"JPXDecode" => "JPX",
                    b"JBIG2Decode" => "JBIG2",
                    _ => "CCITTFax",
                };
                if !last {
                    return Err(FilterError::Unsupported(format!(
                        "{codec} before other filters"
                    )));
                }
                return Ok(Decoded::Image { codec, data: cur });
            }
            other => {
                return Err(FilterError::Unsupported(
                    String::from_utf8_lossy(&other[..other.len().min(32)]).into_owned(),
                ))
            }
        };
        if cur.len() > limit {
            return Err(FilterError::TooLarge);
        }
    }
    Ok(Decoded::Data(cur))
}

fn inflate(data: &[u8], limit: usize, partial: &mut bool) -> Result<Vec<u8>, FilterError> {
    use miniz_oxide::inflate::{
        decompress_to_vec_with_limit, decompress_to_vec_zlib_with_limit, TINFLStatus,
    };
    let zlib = data.len() >= 2
        && data[0] & 0x0F == 8
        && (u16::from(data[0]) << 8 | u16::from(data[1])) % 31 == 0;
    let r = if zlib {
        decompress_to_vec_zlib_with_limit(data, limit)
    } else {
        decompress_to_vec_with_limit(data, limit)
    };
    match r {
        Ok(v) => Ok(v),
        Err(e) if e.status == TINFLStatus::HasMoreOutput => Err(FilterError::TooLarge),
        Err(e) => {
            // Truncated / bad checksum: keep what was decoded.
            *partial = true;
            if e.output.is_empty() && zlib {
                // Some writers emit raw deflate with a zlib-looking header.
                if let Ok(v) = decompress_to_vec_with_limit(&data[2..], limit) {
                    return Ok(v);
                }
            }
            Ok(e.output)
        }
    }
}

fn lzw(data: &[u8], early: bool, limit: usize, partial: &mut bool) -> Result<Vec<u8>, FilterError> {
    use weezl::{decode::Decoder, BitOrder, LzwStatus};
    let mut dec = if early {
        Decoder::with_tiff_size_switch(BitOrder::Msb, 8)
    } else {
        Decoder::new(BitOrder::Msb, 8)
    };
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut input = data;
    loop {
        let r = dec.decode_bytes(input, &mut buf);
        input = &input[r.consumed_in..];
        out.extend_from_slice(&buf[..r.consumed_out]);
        if out.len() > limit {
            return Err(FilterError::TooLarge);
        }
        match r.status {
            Ok(LzwStatus::Done) => break,
            Ok(LzwStatus::Ok) => {
                if r.consumed_in == 0 && r.consumed_out == 0 {
                    break;
                }
            }
            Ok(LzwStatus::NoProgress) => break,
            Err(_) => {
                *partial = true;
                break;
            }
        }
    }
    Ok(out)
}

fn ascii_hex(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() / 2);
    let mut hi: Option<u8> = None;
    for &c in data {
        if c == b'>' {
            break;
        }
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => continue,
        };
        match hi.take() {
            Some(h) => out.push(h << 4 | v),
            None => hi = Some(v),
        }
    }
    if let Some(h) = hi {
        out.push(h << 4);
    }
    out
}

fn ascii85(data: &[u8], limit: usize) -> Result<Vec<u8>, FilterError> {
    let mut out = Vec::with_capacity(data.len() * 4 / 5);
    let mut group = [0u8; 5];
    let mut n = 0;
    let body = data.strip_prefix(b"<~").unwrap_or(data);
    for &c in body {
        match c {
            b'~' => break,
            b'z' if n == 0 => out.extend_from_slice(&[0; 4]),
            b'!'..=b'u' => {
                group[n] = c - b'!';
                n += 1;
                if n == 5 {
                    let v = group.iter().fold(0u64, |a, &d| a * 85 + u64::from(d));
                    out.extend_from_slice(&(v as u32).to_be_bytes());
                    n = 0;
                }
            }
            _ => {}
        }
        if out.len() > limit {
            return Err(FilterError::TooLarge);
        }
    }
    if n > 1 {
        for g in group.iter_mut().skip(n) {
            *g = 84;
        }
        let v = group.iter().fold(0u64, |a, &d| a * 85 + u64::from(d));
        out.extend_from_slice(&(v as u32).to_be_bytes()[..n - 1]);
    }
    Ok(out)
}

fn run_length(data: &[u8], limit: usize) -> Result<Vec<u8>, FilterError> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let l = data[i];
        i += 1;
        match l {
            128 => break,
            0..=127 => {
                let n = usize::from(l) + 1;
                let end = (i + n).min(data.len());
                out.extend_from_slice(&data[i..end]);
                i = end;
            }
            _ => {
                if let Some(&b) = data.get(i) {
                    out.extend(std::iter::repeat_n(b, 257 - usize::from(l)));
                }
                i += 1;
            }
        }
        if out.len() > limit {
            return Err(FilterError::TooLarge);
        }
    }
    Ok(out)
}

/// PNG / TIFF predictors of Flate / LZW.
fn predict(data: Vec<u8>, p: Option<&Dict>, limit: usize) -> Result<Vec<u8>, FilterError> {
    let predictor = params_int(p, b"Predictor", 1);
    if predictor <= 1 {
        return Ok(data);
    }
    let colors = params_int(p, b"Colors", 1).clamp(1, 32) as usize;
    let bpc = params_int(p, b"BitsPerComponent", 8).clamp(1, 16) as usize;
    let columns = params_int(p, b"Columns", 1).clamp(1, 1 << 24) as usize;
    let bpp = (colors * bpc).div_ceil(8).max(1);
    let row = (colors * bpc * columns).div_ceil(8);
    if predictor == 2 {
        if bpc != 8 {
            return Ok(data);
        }
        let mut out = data;
        for r in out.chunks_mut(row) {
            for i in bpp..r.len() {
                r[i] = r[i].wrapping_add(r[i - bpp]);
            }
        }
        return Ok(out);
    }
    // PNG: each row is prefixed by its filter type. The output (every
    // row, the last one padded) must fit the limit before any row buffer
    // is allocated: the row size comes from the parameters, not the data.
    let rows = data.len().div_ceil(row + 1);
    if row > limit || rows.saturating_mul(row) > limit {
        return Err(FilterError::TooLarge);
    }
    let mut out = Vec::with_capacity(data.len());
    let mut prev = vec![0u8; row];
    for chunk in data.chunks(row + 1) {
        if chunk.len() < 2 {
            break;
        }
        let ty = chunk[0];
        let mut cur = chunk[1..].to_vec();
        cur.resize(row, 0);
        for i in 0..row {
            let a = if i >= bpp { cur[i - bpp] } else { 0 };
            let b = prev[i];
            let c = if i >= bpp { prev[i - bpp] } else { 0 };
            cur[i] = match ty {
                1 => cur[i].wrapping_add(a),
                2 => cur[i].wrapping_add(b),
                3 => cur[i].wrapping_add(((u16::from(a) + u16::from(b)) / 2) as u8),
                4 => {
                    let p = i16::from(a) + i16::from(b) - i16::from(c);
                    let (pa, pb, pc) = (
                        (p - i16::from(a)).abs(),
                        (p - i16::from(b)).abs(),
                        (p - i16::from(c)).abs(),
                    );
                    let pred = if pa <= pb && pa <= pc {
                        a
                    } else if pb <= pc {
                        b
                    } else {
                        c
                    };
                    cur[i].wrapping_add(pred)
                }
                _ => cur[i],
            };
        }
        out.extend_from_slice(&cur);
        if out.len() > limit {
            return Err(FilterError::TooLarge);
        }
        prev = cur;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_filters() {
        assert_eq!(ascii_hex(b"48 65 6C6C6F>"), b"Hello");
        assert_eq!(
            ascii85(b"<~87cURD]i,\"Ebo80~>", 100).unwrap(),
            b"Hello World!"
        );
        assert_eq!(
            run_length(&[2, b'a', b'b', b'c', 254, b'x', 128], 100).unwrap(),
            b"abcxxx"
        );
        let z = miniz_oxide::deflate::compress_to_vec_zlib(b"BT (x) Tj ET", 6);
        let mut partial = false;
        match decode(&z, &[(b"FlateDecode".to_vec(), None)], 100, &mut partial).unwrap() {
            Decoded::Data(d) => assert_eq!(d, b"BT (x) Tj ET"),
            Decoded::Image { .. } => panic!(),
        }
        let big = miniz_oxide::deflate::compress_to_vec_zlib(&vec![0u8; 1 << 20], 9);
        assert!(matches!(
            decode(&big, &[(b"FlateDecode".to_vec(), None)], 1000, &mut partial),
            Err(FilterError::TooLarge)
        ));
    }

    fn parms(predictor: i64, colors: i64, bpc: i64, columns: i64) -> Dict {
        Dict(vec![
            (b"Predictor".to_vec(), Obj::Int(predictor)),
            (b"Colors".to_vec(), Obj::Int(colors)),
            (b"BitsPerComponent".to_vec(), Obj::Int(bpc)),
            (b"Columns".to_vec(), Obj::Int(columns)),
        ])
    }

    /// Predictor output that cannot fit the stream limit is refused
    /// before any row buffer is allocated; ordinary predicted data still
    /// decodes.
    #[test]
    fn predictor_rows_are_bounded_by_the_limit() {
        let z = miniz_oxide::deflate::compress_to_vec_zlib(&[2, 1, 2, 3], 6);
        let limit = 64 * 1024 * 1024;
        let t = std::time::Instant::now();
        for (colors, bpc, columns) in [(32, 16, 4 << 20), (32, 16, 1 << 24), (5, 8, 1 << 24)] {
            let f = [(
                b"FlateDecode".to_vec(),
                Some(parms(12, colors, bpc, columns)),
            )];
            let mut partial = false;
            assert!(
                matches!(
                    decode(&z, &f, limit, &mut partial),
                    Err(FilterError::TooLarge)
                ),
                "{colors} {bpc} {columns}"
            );
        }
        assert!(
            t.elapsed() < std::time::Duration::from_millis(100),
            "{:?}",
            t.elapsed()
        );
        // Ordinary predicted data still decodes (two rows of 3 bytes).
        let rows = [1u8, 10, 1, 1, 2, 1, 1, 1];
        let z = miniz_oxide::deflate::compress_to_vec_zlib(&rows, 6);
        let f = [(b"FlateDecode".to_vec(), Some(parms(12, 1, 8, 3)))];
        let mut partial = false;
        match decode(&z, &f, limit, &mut partial).unwrap() {
            Decoded::Data(d) => assert_eq!(d, [10, 11, 12, 11, 12, 13]),
            Decoded::Image { .. } => panic!(),
        }
    }
}
