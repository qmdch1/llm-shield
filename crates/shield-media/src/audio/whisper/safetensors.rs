//! Minimal streaming reader for the safetensors format: an 8-byte
//! little-endian header length, a JSON header (`name -> {dtype, shape,
//! data_offsets}`), then the raw little-endian tensor data. Only `F32`
//! tensors are needed (the pinned Whisper checkpoints are float32).
//!
//! The file is read once, front to back, and each tensor is converted to
//! `f32` as it streams by: the raw file is never held in memory, so loading
//! whisper-small needs about 1 GB (the weights) instead of 2 GB (file +
//! weights). The caller hashes the same stream and discards the result
//! unless the pinned SHA-256 matches; the bounds checks here are defence
//! in depth.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Read;

#[derive(Debug)]
struct Entry {
    dtype: String,
    shape: Vec<usize>,
    /// The values (`F32` tensors only).
    data: Option<Vec<f32>>,
}

/// The tensors of a file, by name. [`f32`](Self::f32) moves a tensor out
/// (each one is taken once).
#[derive(Debug)]
pub(crate) struct Tensors {
    entries: RefCell<HashMap<String, Entry>>,
}

/// Bytes read per step while streaming (a multiple of 4).
const CHUNK: usize = 1 << 20;

fn skip(r: &mut impl Read, mut n: u64, buf: &mut [u8]) -> Result<(), String> {
    while n > 0 {
        let k = usize::try_from(n).unwrap_or(usize::MAX).min(buf.len());
        r.read_exact(&mut buf[..k])
            .map_err(|e| format!("safetensors: {e}"))?;
        n -= k as u64;
    }
    Ok(())
}

impl Tensors {
    /// Parses a whole file held in memory (tests).
    #[cfg(test)]
    pub fn parse(b: &[u8]) -> Result<Self, String> {
        Self::read(&mut &b[..], b.len() as u64)
    }

    /// Reads a file of `len` bytes from `r` to its end.
    pub fn read(r: &mut impl Read, len: u64) -> Result<Self, String> {
        let mut head = [0u8; 8];
        r.read_exact(&mut head)
            .map_err(|_| "safetensors: file too short")?;
        let n = u64::from_le_bytes(head);
        if n > 16 * 1024 * 1024 || n > len.saturating_sub(8) {
            return Err("safetensors: bad header length".into());
        }
        let mut header = vec![0u8; n as usize];
        r.read_exact(&mut header)
            .map_err(|e| format!("safetensors: {e}"))?;
        let header: serde_json::Value = serde_json::from_slice(&header)
            .map_err(|e| format!("safetensors: header is not JSON: {e}"))?;
        let obj = header
            .as_object()
            .ok_or("safetensors: header is not an object")?;
        let data_len = len - 8 - n;
        // (start, end, name, dtype, shape) in file order.
        let mut layout = Vec::with_capacity(obj.len());
        for (name, v) in obj {
            if name == "__metadata__" {
                continue;
            }
            let bad = || format!("safetensors: bad entry {name:?}");
            let dtype = v["dtype"].as_str().ok_or_else(bad)?.to_string();
            let shape = v["shape"]
                .as_array()
                .ok_or_else(bad)?
                .iter()
                .map(|d| d.as_u64().and_then(|d| usize::try_from(d).ok()))
                .collect::<Option<Vec<usize>>>()
                .ok_or_else(bad)?;
            let off = v["data_offsets"].as_array().ok_or_else(bad)?;
            let (Some(start), Some(end)) = (
                off.first().and_then(serde_json::Value::as_u64),
                off.get(1).and_then(serde_json::Value::as_u64),
            ) else {
                return Err(bad());
            };
            if start > end || end > data_len {
                return Err(bad());
            }
            layout.push((start, end, name.clone(), dtype, shape));
        }
        layout.sort_by_key(|e| (e.0, e.1));
        let mut buf = vec![0u8; CHUNK];
        let mut pos = 0u64;
        let mut entries = HashMap::with_capacity(layout.len());
        for (start, end, name, dtype, shape) in layout {
            if start < pos {
                return Err(format!("safetensors: overlapping entry {name:?}"));
            }
            skip(r, start - pos, &mut buf)?;
            let size = end - start;
            let data = if dtype == "F32" && size.is_multiple_of(4) {
                let count = usize::try_from(size / 4).map_err(|_| "safetensors: tensor size")?;
                let mut out = Vec::with_capacity(count);
                let mut left = size;
                while left > 0 {
                    let k = usize::try_from(left).unwrap_or(CHUNK).min(CHUNK);
                    r.read_exact(&mut buf[..k])
                        .map_err(|e| format!("safetensors: {e}"))?;
                    out.extend(
                        buf[..k]
                            .as_chunks::<4>()
                            .0
                            .iter()
                            .map(|c| f32::from_le_bytes(*c)),
                    );
                    left -= k as u64;
                }
                Some(out)
            } else {
                skip(r, size, &mut buf)?;
                None
            };
            pos = end;
            entries.insert(name, Entry { dtype, shape, data });
        }
        // The rest of the file (hashed by the caller's reader).
        skip(r, data_len - pos, &mut buf)?;
        if r.read(&mut buf[..1])
            .map_err(|e| format!("safetensors: {e}"))?
            != 0
        {
            return Err("safetensors: data after the declared length".into());
        }
        Ok(Self {
            entries: RefCell::new(entries),
        })
    }

    /// Takes the `F32` tensor `name`, which must have exactly `shape`.
    pub fn f32(&self, name: &str, shape: &[usize]) -> Result<Vec<f32>, String> {
        let mut entries = self.entries.borrow_mut();
        let e = entries
            .get(name)
            .ok_or_else(|| format!("tensor {name} missing"))?;
        if e.dtype != "F32" {
            return Err(format!("tensor {name}: dtype {} (F32 expected)", e.dtype));
        }
        if e.shape != shape {
            return Err(format!(
                "tensor {name}: shape {:?} ({shape:?} expected)",
                e.shape
            ));
        }
        let count: usize = shape.iter().product();
        if e.data.as_ref().map(Vec::len) != Some(count) {
            return Err(format!("tensor {name}: size does not match its shape"));
        }
        entries
            .remove(name)
            .and_then(|e| e.data)
            .ok_or_else(|| format!("tensor {name} missing"))
    }

    /// Whether `name` exists (and was not taken yet).
    pub fn has(&self, name: &str) -> bool {
        self.entries.borrow().contains_key(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(header: &str, data: &[u8]) -> Vec<u8> {
        let mut b = (header.len() as u64).to_le_bytes().to_vec();
        b.extend_from_slice(header.as_bytes());
        b.extend_from_slice(data);
        b
    }

    #[test]
    fn reads_f32_and_checks_shape() {
        let mut data = Vec::new();
        for v in [1.0f32, -2.5, 3.0, 0.25] {
            data.extend_from_slice(&v.to_le_bytes());
        }
        let b = file(
            r#"{"__metadata__":{"format":"pt"},"a":{"dtype":"F32","shape":[2,2],"data_offsets":[0,16]}}"#,
            &data,
        );
        let t = Tensors::parse(&b).unwrap();
        assert!(t.f32("a", &[4]).is_err());
        assert!(t.f32("b", &[1]).is_err());
        assert!(t.has("a"));
        assert_eq!(t.f32("a", &[2, 2]).unwrap(), vec![1.0, -2.5, 3.0, 0.25]);
        // Taken once.
        assert!(!t.has("a"));
        assert!(t.f32("a", &[2, 2]).is_err());
        // Read as a stream: gaps and trailing bytes are consumed, data
        // past the declared length is refused.
        let mut gap = vec![0u8; 8];
        gap.extend_from_slice(&data);
        gap.extend_from_slice(&[7, 7, 7, 7]);
        let b = file(
            r#"{"x":{"dtype":"F16","shape":[2],"data_offsets":[0,4]},"a":{"dtype":"F32","shape":[4],"data_offsets":[8,24]}}"#,
            &gap,
        );
        let t = Tensors::read(&mut &b[..], b.len() as u64).unwrap();
        assert_eq!(t.f32("a", &[4]).unwrap(), vec![1.0, -2.5, 3.0, 0.25]);
        assert!(t.f32("x", &[2]).unwrap_err().contains("F16"));
        assert!(Tensors::read(&mut &b[..], b.len() as u64 - 1).is_err());
        let overlap = file(
            r#"{"a":{"dtype":"F32","shape":[4],"data_offsets":[0,16]},"b":{"dtype":"F32","shape":[1],"data_offsets":[8,12]}}"#,
            &data,
        );
        assert!(Tensors::parse(&overlap).is_err());
        let bad = file(
            r#"{"a":{"dtype":"F32","shape":[8],"data_offsets":[0,32]}}"#,
            &data,
        );
        assert!(Tensors::parse(&bad).is_err());
        assert!(Tensors::parse(b"\xff\xff\xff\xff\xff\xff\xff\xff{}").is_err());
    }
}
