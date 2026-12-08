//! Minimal reader for the safetensors format: an 8-byte little-endian
//! header length, a JSON header (`name -> {dtype, shape, data_offsets}`),
//! then the raw little-endian tensor data. Only `F32` tensors are needed
//! (the pinned Whisper checkpoints are float32). The file has already been
//! checked against its pinned SHA-256; the bounds checks here are defence
//! in depth.

use std::collections::HashMap;

#[derive(Debug)]
struct Entry {
    dtype: String,
    shape: Vec<usize>,
    start: usize,
    end: usize,
}

/// Parsed tensor directory over the file bytes.
#[derive(Debug)]
pub(crate) struct Tensors<'a> {
    data: &'a [u8],
    entries: HashMap<String, Entry>,
}

impl<'a> Tensors<'a> {
    pub fn parse(b: &'a [u8]) -> Result<Self, String> {
        let head: [u8; 8] = b
            .get(..8)
            .and_then(|s| s.try_into().ok())
            .ok_or("safetensors: file too short")?;
        let n = usize::try_from(u64::from_le_bytes(head)).map_err(|_| "safetensors: header")?;
        if n > 16 * 1024 * 1024 || n > b.len() - 8 {
            return Err("safetensors: bad header length".into());
        }
        let header: serde_json::Value = serde_json::from_slice(&b[8..8 + n])
            .map_err(|e| format!("safetensors: header is not JSON: {e}"))?;
        let obj = header
            .as_object()
            .ok_or("safetensors: header is not an object")?;
        let data = &b[8 + n..];
        let mut entries = HashMap::with_capacity(obj.len());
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
            let (start, end) = (
                usize::try_from(start).map_err(|_| bad())?,
                usize::try_from(end).map_err(|_| bad())?,
            );
            if start > end || end > data.len() {
                return Err(bad());
            }
            entries.insert(
                name.clone(),
                Entry {
                    dtype,
                    shape,
                    start,
                    end,
                },
            );
        }
        Ok(Self { data, entries })
    }

    /// The `F32` tensor `name`, which must have exactly `shape`.
    pub fn f32(&self, name: &str, shape: &[usize]) -> Result<Vec<f32>, String> {
        let e = self
            .entries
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
        if e.end - e.start != count * 4 {
            return Err(format!("tensor {name}: size does not match its shape"));
        }
        Ok(self.data[e.start..e.end]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| f32::from_le_bytes(*c))
            .collect())
    }

    /// Whether `name` exists.
    pub fn has(&self, name: &str) -> bool {
        self.entries.contains_key(name)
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
        assert_eq!(t.f32("a", &[2, 2]).unwrap(), vec![1.0, -2.5, 3.0, 0.25]);
        assert!(t.f32("a", &[4]).is_err());
        assert!(t.f32("b", &[1]).is_err());
        let bad = file(
            r#"{"a":{"dtype":"F32","shape":[8],"data_offsets":[0,32]}}"#,
            &data,
        );
        assert!(Tensors::parse(&bad).is_err());
        assert!(Tensors::parse(b"\xff\xff\xff\xff\xff\xff\xff\xff{}").is_err());
    }
}
