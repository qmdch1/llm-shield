//! VBA projects (MS-OVBA): is there code beyond the document / sheet
//! modules Office creates with only `Attribute` lines?
//!
//! The `VBA/dir` stream (compressed container) lists the modules with their
//! stream names and source offsets; each module's source (compressed after
//! the p-code) is decompressed and checked. A project that cannot be parsed
//! counts as code (fail closed).

use super::{latin1, u16_at, u32_at, Ole};
use crate::document::Ctx;
use crate::MediaError;

/// Most decompressed bytes of one dir / module stream.
const MAX_SOURCE: usize = 16 << 20;

/// MS-OVBA 2.4.1 decompression of a CompressedContainer.
pub(crate) fn decompress(b: &[u8], limit: usize) -> Option<Vec<u8>> {
    if b.first() != Some(&1) {
        return None;
    }
    let mut out: Vec<u8> = Vec::new();
    let mut i = 1usize;
    while i + 2 <= b.len() {
        let header = u16_at(b, i)?;
        let size = usize::from(header & 0x0FFF) + 3;
        let compressed = header & 0x8000 != 0;
        let end = (i + size).min(b.len());
        let chunk_start = out.len();
        let mut p = i + 2;
        if !compressed {
            out.extend_from_slice(b.get(p..(p + 4096).min(b.len()))?);
            i = end.max(p + 4096).min(b.len().max(p));
            if out.len() > limit {
                return None;
            }
            if i <= p {
                break;
            }
            continue;
        }
        while p < end {
            let flags = b[p];
            p += 1;
            for bit in 0..8 {
                if p >= end {
                    break;
                }
                if flags & (1 << bit) == 0 {
                    out.push(b[p]);
                    p += 1;
                } else {
                    let token = u16_at(b, p)?;
                    p += 2;
                    let diff = out.len() - chunk_start;
                    let bits = (usize::BITS - diff.saturating_sub(1).leading_zeros()).max(4);
                    let len_mask = 0xFFFFu16 >> bits;
                    let length = usize::from(token & len_mask) + 3;
                    let offset = usize::from(token >> (16 - bits)) + 1;
                    if offset > diff {
                        return None;
                    }
                    for _ in 0..length {
                        let c = out[out.len() - offset];
                        out.push(c);
                    }
                }
                if out.len() > limit {
                    return None;
                }
            }
        }
        i = end;
    }
    Some(out)
}

/// Whether module source holds code (not only `Attribute` / `Option`
/// lines and comments).
pub(crate) fn source_has_code(src: &str) -> bool {
    src.lines().map(str::trim).any(|l| {
        let low = l.to_ascii_lowercase();
        !(l.is_empty()
            || low.starts_with("attribute ")
            || low.starts_with("option ")
            || low.starts_with('\'')
            || low.starts_with("rem "))
    })
}

/// Modules with code of the project in storage `root` (`Macros`,
/// `_VBA_PROJECT_CUR`); `["(unreadable project)"]` when it cannot be parsed.
pub(crate) fn code_modules(
    ole: &mut Ole<'_>,
    root: &str,
    cx: &mut Ctx<'_>,
) -> Result<Vec<String>, MediaError> {
    let unreadable = || vec!["(unreadable project)".to_string()];
    let Some(raw) = ole.read_opt(&format!("{root}/VBA/dir"), cx)? else {
        return Ok(unreadable());
    };
    let limit = MAX_SOURCE.min(usize::try_from(cx.stream_budget()).unwrap_or(MAX_SOURCE));
    let Some(dir) = decompress(&raw, limit) else {
        return Ok(unreadable());
    };
    cx.charge(dir.len() as u64)?;
    let mut codepage: Option<&'static encoding_rs::Encoding> = None;
    let mut modules: Vec<(String, String, u32)> = Vec::new();
    let (mut name, mut stream, mut offset) = (String::new(), String::new(), 0u32);
    let mut i = 0usize;
    while let (Some(id), Some(size)) = (u16_at(&dir, i), u32_at(&dir, i + 2)) {
        cx.tick("vba:dir")?;
        if id == 0x0009 {
            // PROJECTVERSION: its size field is 4, the data 6 bytes.
            i += 12;
            continue;
        }
        let size = size as usize;
        let Some(data) = dir.get(i + 6..(i + 6).saturating_add(size)) else {
            break;
        };
        let text = |d: &[u8]| match codepage {
            Some(e) => e.decode_without_bom_handling(d).0.into_owned(),
            None => latin1(d),
        };
        match id {
            0x0003 => {
                codepage = u16_at(data, 0)
                    .and_then(|cp| crate::document::encoding::for_codepage(i64::from(cp)));
            }
            0x0019 => name = text(data),
            0x001A => stream = text(data),
            0x0031 => offset = u32_at(data, 0).unwrap_or(0),
            0x002B if modules.len() < 1024 => {
                modules.push((
                    std::mem::take(&mut name),
                    std::mem::take(&mut stream),
                    offset,
                ));
            }
            _ => {}
        }
        i += 6 + size;
    }
    if modules.is_empty() {
        return Ok(unreadable());
    }
    let mut code = Vec::new();
    for (name, stream, offset) in modules {
        let path = format!("{root}/VBA/{stream}");
        let Some(data) = ole.read_opt(&path, cx)? else {
            code.push(format!("{name} (missing stream)"));
            continue;
        };
        let src = data.get(offset as usize..).and_then(|b| {
            decompress(
                b,
                MAX_SOURCE.min(usize::try_from(cx.stream_budget()).unwrap_or(0)),
            )
        });
        match src {
            Some(src) => {
                cx.charge(src.len() as u64)?;
                let text = match codepage {
                    Some(e) => e.decode_without_bom_handling(&src).0.into_owned(),
                    None => latin1(&src),
                };
                if source_has_code(&text) {
                    code.push(name);
                }
            }
            None => code.push(format!("{name} (unreadable source)")),
        }
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decompression_example_from_ms_ovba() {
        // MS-OVBA 3.2.1 "No compression" / 3.2.2 examples.
        let c = [
            0x01, 0x19, 0xB0, 0x00, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x00, 0x69,
            0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F, 0x70, 0x00, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76,
            0x2E,
        ];
        assert_eq!(
            decompress(&c, 1 << 20).as_deref(),
            Some(&b"abcdefghijklmnopqrstuv."[..])
        );
        let c = [
            0x01, 0x2F, 0xB0, 0x00, 0x23, 0x61, 0x61, 0x61, 0x62, 0x63, 0x64, 0x65, 0x82, 0x66,
            0x00, 0x70, 0x61, 0x67, 0x68, 0x69, 0x6A, 0x01, 0x38, 0x08, 0x61, 0x6B, 0x6C, 0x00,
            0x30, 0x6D, 0x6E, 0x6F, 0x70, 0x06, 0x71, 0x02, 0x70, 0x04, 0x10, 0x72, 0x73, 0x74,
            0x75, 0x76, 0x10, 0x77, 0x78, 0x79, 0x7A, 0x00, 0x3C,
        ];
        assert_eq!(
            decompress(&c, 1 << 20).as_deref(),
            Some(&b"#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa"[..])
        );
        assert_eq!(decompress(&[0x02, 0, 0], 100), None);
    }

    #[test]
    fn code_detection() {
        assert!(!source_has_code(
            "Attribute VB_Name = \"ThisWorkbook\"\r\nAttribute VB_Base = \"0{00020819}\"\r\nOption Explicit\r\n' note\r\n"
        ));
        assert!(source_has_code(
            "Attribute VB_Name = \"Module1\"\r\nSub AutoOpen()\r\n Shell \"calc\"\r\nEnd Sub"
        ));
    }
}
