//! A strict, bounded ZIP reader for OOXML / ODF packages.
//!
//! The central directory is authoritative; every local header is checked
//! against it. Refused (fail-closed, the package is not inspected):
//! multi-disk archives, encrypted entries, compression methods other than
//! stored / deflate, names with path traversal (`..`, absolute, drive
//! letters, backslashes, control characters), duplicate names (OPC names
//! are case-insensitive), local / central header disagreement, overlapping
//! entries (non-recursive zip bombs), more than `max_zip_entries` entries,
//! a total declared size over the decompression budget, entries over
//! `max_stream_bytes`, compression ratios over `max_zip_ratio` (entries
//! larger than 1 MiB), entries that inflate to more or less than declared,
//! and CRC mismatches. Data before the first entry (another format glued
//! in front) is reported as `doc.polyglot`.

use std::collections::HashSet;
use std::ops::Range;

use super::Ctx;
use crate::{MediaError, MediaKind, Severity};

/// One stored file.
#[derive(Debug, Clone)]
pub(crate) struct Entry {
    pub name: String,
    method: u16,
    crc: u32,
    comp: u64,
    pub size: u64,
    data: Range<usize>,
}

impl Entry {
    pub(crate) fn is_dir(&self) -> bool {
        self.name.ends_with('/')
    }
}

/// An opened archive.
#[derive(Debug)]
pub(crate) struct Archive<'a> {
    data: &'a [u8],
    pub entries: Vec<Entry>,
}

fn bad(reason: impl Into<String>) -> MediaError {
    MediaError::decode(MediaKind::Document, format!("ZIP: {}", reason.into()))
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Why an entry name is unsafe, if it is.
fn unsafe_name(name: &str) -> Option<&'static str> {
    if name.is_empty() {
        return Some("empty name");
    }
    if name.chars().any(|c| c.is_control()) {
        return Some("control character in name");
    }
    if name.contains('\\') {
        return Some("backslash in name");
    }
    if name.starts_with('/') {
        return Some("absolute path");
    }
    let b = name.as_bytes();
    if b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
        return Some("drive letter");
    }
    if name.split('/').any(|seg| seg == "..") {
        return Some("path traversal (..)");
    }
    None
}

impl<'a> Archive<'a> {
    /// Parses and validates the directory (no entry is decompressed).
    pub(crate) fn open(data: &'a [u8], cx: &mut Ctx<'_>) -> Result<Self, MediaError> {
        let cfg = cx.cfg;
        // End of central directory: the last signature whose comment
        // reaches exactly the end of the file, else the last one.
        let min = data.len().saturating_sub(22 + 65_535);
        let mut eocd = None;
        let mut i = data.len().saturating_sub(22);
        loop {
            if data[i..].starts_with(b"PK\x05\x06") {
                let clen = usize::from(u16_at(data, i + 20).unwrap_or(0));
                if i + 22 + clen == data.len() {
                    eocd = Some(i);
                    break;
                }
                if eocd.is_none() {
                    eocd = Some(i);
                }
            }
            if i == min || i == 0 {
                break;
            }
            i -= 1;
        }
        let eocd = eocd.ok_or_else(|| bad("no end of central directory"))?;
        let clen = usize::from(u16_at(data, eocd + 20).unwrap_or(0));
        if eocd + 22 + clen < data.len() {
            cx.signal(
                "doc.polyglot",
                Severity::Medium,
                format!(
                    "{} bytes after the end of the ZIP archive",
                    data.len() - (eocd + 22 + clen)
                ),
            );
        }
        let disk = u16_at(data, eocd + 4).unwrap_or(1);
        let cd_disk = u16_at(data, eocd + 6).unwrap_or(1);
        let mut count = u64::from(u16_at(data, eocd + 10).unwrap_or(0));
        let mut cd_size = u64::from(u32_at(data, eocd + 12).unwrap_or(0));
        let mut cd_off = u64::from(u32_at(data, eocd + 16).unwrap_or(0));
        let mut cd_end = eocd as u64;
        if count == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_off == 0xFFFF_FFFF {
            // ZIP64: locator right before the EOCD.
            let loc = eocd
                .checked_sub(20)
                .filter(|&l| data[l..].starts_with(b"PK\x06\x07"))
                .ok_or_else(|| bad("ZIP64 locator missing"))?;
            let rec = u64_at(data, loc + 8).ok_or_else(|| bad("ZIP64 locator"))?;
            let rec = usize::try_from(rec).map_err(|_| bad("ZIP64 record offset"))?;
            // The record may be shifted by prepended data: it must sit
            // right before the locator.
            let rec_pos = if data
                .get(rec..)
                .is_some_and(|d| d.starts_with(b"PK\x06\x06"))
            {
                rec
            } else {
                let rec = loc.checked_sub(56);
                let size = rec.and_then(|r| u64_at(data, r + 4)).unwrap_or(0);
                if let Some(r) = rec.filter(|&r| size == 44 && data[r..].starts_with(b"PK\x06\x06"))
                {
                    r
                } else {
                    return Err(bad("ZIP64 end of central directory missing"));
                }
            };
            count = u64_at(data, rec_pos + 32).ok_or_else(|| bad("ZIP64 record"))?;
            cd_size = u64_at(data, rec_pos + 40).ok_or_else(|| bad("ZIP64 record"))?;
            cd_off = u64_at(data, rec_pos + 48).ok_or_else(|| bad("ZIP64 record"))?;
            cd_end = rec_pos as u64;
        } else if disk != 0 || cd_disk != 0 {
            return Err(bad("multi-disk archives are refused"));
        }
        if count > cfg.max_zip_entries as u64 {
            return Err(MediaError::too_large(
                "zip_entries",
                cfg.max_zip_entries as u64,
                count,
            ));
        }
        let cd_start = cd_end
            .checked_sub(cd_size)
            .ok_or_else(|| bad("central directory size"))?;
        // Data glued in front shifts every offset by `prefix`.
        let prefix = cd_start
            .checked_sub(cd_off)
            .ok_or_else(|| bad("central directory offset"))?;
        let mut pos = cd_start as usize;
        let cd_end = cd_end as usize;
        let mut entries: Vec<Entry> = Vec::with_capacity(count as usize);
        let mut names = HashSet::new();
        let mut spans: Vec<Range<usize>> = Vec::new();
        let mut total: u64 = 0;
        for _ in 0..count {
            cx.tick("zip:directory")?;
            if pos + 46 > cd_end || !data[pos..].starts_with(b"PK\x01\x02") {
                return Err(bad("corrupt central directory"));
            }
            let flags = u16_at(data, pos + 8).unwrap_or(0);
            let method = u16_at(data, pos + 10).unwrap_or(0);
            let crc = u32_at(data, pos + 16).unwrap_or(0);
            let mut comp = u64::from(u32_at(data, pos + 20).unwrap_or(0));
            let mut size = u64::from(u32_at(data, pos + 24).unwrap_or(0));
            let nlen = usize::from(u16_at(data, pos + 28).unwrap_or(0));
            let xlen = usize::from(u16_at(data, pos + 30).unwrap_or(0));
            let clen = usize::from(u16_at(data, pos + 32).unwrap_or(0));
            let disk_start = u16_at(data, pos + 34).unwrap_or(0);
            let mut local = u64::from(u32_at(data, pos + 42).unwrap_or(0));
            let name_bytes = data
                .get(pos + 46..pos + 46 + nlen)
                .ok_or_else(|| bad("truncated central directory"))?;
            let extra = data
                .get(pos + 46 + nlen..pos + 46 + nlen + xlen)
                .ok_or_else(|| bad("truncated central directory"))?;
            // ZIP64 extended information.
            let mut x = 0;
            while x + 4 <= extra.len() {
                let id = u16_at(extra, x).unwrap_or(0);
                let len = usize::from(u16_at(extra, x + 2).unwrap_or(0));
                let body = extra.get(x + 4..x + 4 + len).unwrap_or(&[]);
                if id == 1 {
                    let mut o = 0;
                    if size == 0xFFFF_FFFF {
                        size = u64_at(body, o).ok_or_else(|| bad("ZIP64 extra"))?;
                        o += 8;
                    }
                    if comp == 0xFFFF_FFFF {
                        comp = u64_at(body, o).ok_or_else(|| bad("ZIP64 extra"))?;
                        o += 8;
                    }
                    if local == 0xFFFF_FFFF {
                        local = u64_at(body, o).ok_or_else(|| bad("ZIP64 extra"))?;
                    }
                }
                x += 4 + len;
            }
            pos += 46 + nlen + xlen + clen;
            let name = std::str::from_utf8(name_bytes)
                .map_err(|_| bad("entry name is not UTF-8"))?
                .to_string();
            if let Some(why) = unsafe_name(&name) {
                return Err(bad(format!("unsafe entry name: {why}")));
            }
            if !names.insert(name.to_lowercase()) {
                return Err(bad("duplicate entry name"));
            }
            if disk_start != 0 && disk_start != 0xFFFF {
                return Err(bad("multi-disk archives are refused"));
            }
            if flags & 0x0041 != 0 {
                return Err(bad("encrypted entries are refused"));
            }
            if method != 0 && method != 8 {
                return Err(bad(format!("compression method {method} is not supported")));
            }
            if method == 0 && comp != size {
                return Err(bad("stored entry with different sizes"));
            }
            if size > cfg.max_stream_bytes {
                return Err(MediaError::too_large(
                    "zip_entry_bytes",
                    cfg.max_stream_bytes,
                    size,
                ));
            }
            if size > 1024 * 1024 && size / comp.max(1) > u64::from(cfg.max_zip_ratio) {
                return Err(MediaError::too_large(
                    "zip_ratio",
                    u64::from(cfg.max_zip_ratio),
                    size / comp.max(1),
                ));
            }
            total = total.saturating_add(size);
            if total > cfg.max_decompressed_bytes {
                return Err(MediaError::too_large(
                    "zip_uncompressed",
                    cfg.max_decompressed_bytes,
                    total,
                ));
            }
            // Local header.
            // The offset may come from a ZIP64 extra field (any u64).
            let lh = usize::try_from(local.saturating_add(prefix))
                .ok()
                .filter(|&l| l.checked_add(30).is_some_and(|e| e <= data.len()))
                .ok_or_else(|| bad("local header missing"))?;
            if !data[lh..].starts_with(b"PK\x03\x04") {
                return Err(bad("local header missing"));
            }
            let lflags = u16_at(data, lh + 6).unwrap_or(0);
            let lmethod = u16_at(data, lh + 8).unwrap_or(0);
            let lnlen = usize::from(u16_at(data, lh + 26).unwrap_or(0));
            let lxlen = usize::from(u16_at(data, lh + 28).unwrap_or(0));
            if data.get(lh + 30..lh + 30 + lnlen) != Some(name_bytes) {
                return Err(bad("local and central entry names differ"));
            }
            if lmethod != method || (lflags & 0x0041) != (flags & 0x0041) {
                return Err(bad("local and central headers differ"));
            }
            let start = lh + 30 + lnlen + lxlen;
            let end = usize::try_from(comp)
                .ok()
                .and_then(|c| start.checked_add(c))
                .filter(|&e| e <= data.len())
                .ok_or_else(|| bad("entry data out of bounds"))?;
            spans.push(lh..end);
            entries.push(Entry {
                name,
                method,
                crc,
                comp,
                size,
                data: start..end,
            });
        }
        spans.sort_by_key(|r| r.start);
        for w in spans.windows(2) {
            if w[1].start < w[0].end {
                return Err(bad("overlapping entries (zip bomb)"));
            }
        }
        let first = spans.first().map_or(0, |r| r.start);
        if first > 0 {
            let head = &data[..first.min(4096)];
            let what = crate::sniff::identify_other(head)
                .or_else(|| head.starts_with(b"%PDF").then_some("application/pdf"))
                .or_else(|| {
                    head.starts_with(b"MZ")
                        .then_some("application/x-msdownload")
                })
                .unwrap_or("unknown data");
            cx.signal(
                "doc.polyglot",
                Severity::High,
                format!("{first} bytes ({what}) before the first ZIP entry"),
            );
        }
        Ok(Self { data, entries })
    }

    /// Index of the entry named `name` (case-insensitive, as in OPC).
    pub(crate) fn find(&self, name: &str) -> Option<usize> {
        self.entries
            .iter()
            .position(|e| e.name.eq_ignore_ascii_case(name))
    }

    /// Decompresses entry `i` (bounded by its declared size, the per-entry
    /// limit and the document budget; CRC checked).
    pub(crate) fn read(&self, i: usize, cx: &mut Ctx<'_>) -> Result<Vec<u8>, MediaError> {
        let e = &self.entries[i];
        cx.deadline.check("zip:inflate")?;
        if e.size > cx.stream_budget() {
            return Err(MediaError::too_large(
                "decompressed_bytes",
                cx.cfg.max_decompressed_bytes,
                e.size,
            ));
        }
        let raw = &self.data[e.data.clone()];
        let out = if e.method == 0 {
            raw.to_vec()
        } else {
            let limit = usize::try_from(e.size).map_err(|_| bad("entry size"))?;
            // Inflated into a buffer of the declared size (checked against
            // the budget above): a growing vector would hold up to twice
            // the entry while it doubles.
            let mut v = vec![0u8; limit];
            match miniz_oxide::inflate::decompress_slice_iter_to_slice(
                &mut v,
                std::iter::once(raw),
                false,
                true,
            ) {
                Ok(n) => {
                    v.truncate(n);
                    v
                }
                Err(miniz_oxide::inflate::TINFLStatus::HasMoreOutput) => {
                    return Err(bad(format!(
                        "entry {} inflates beyond its declared size",
                        short(&e.name)
                    )))
                }
                Err(_) => return Err(bad(format!("corrupt deflate data in {}", short(&e.name)))),
            }
        };
        if out.len() as u64 != e.size {
            return Err(bad(format!(
                "entry {} has another size than declared",
                short(&e.name)
            )));
        }
        if crc32fast::hash(&out) != e.crc {
            return Err(bad(format!("CRC mismatch in {}", short(&e.name))));
        }
        cx.charge(out.len() as u64)?;
        let _ = e.comp;
        Ok(out)
    }

    /// The raw (still compressed) first bytes of entry `i`, for sniffing
    /// nested formats without inflating them.
    pub(crate) fn peek(&self, i: usize, cx: &mut Ctx<'_>) -> Result<Vec<u8>, MediaError> {
        let e = &self.entries[i];
        if e.method == 0 {
            let r = &self.data[e.data.clone()];
            return Ok(r[..r.len().min(64)].to_vec());
        }
        let raw = &self.data[e.data.clone()];
        match miniz_oxide::inflate::decompress_to_vec_with_limit(raw, 64) {
            Ok(v) => Ok(v),
            Err(err) if err.status == miniz_oxide::inflate::TINFLStatus::HasMoreOutput => {
                cx.charge(64)?;
                Ok(err.output)
            }
            Err(_) => Err(bad(format!("corrupt deflate data in {}", short(&e.name)))),
        }
    }
}

/// Entry name for messages (bounded).
pub(crate) fn short(name: &str) -> String {
    let n: String = name.chars().take(80).collect();
    if n.len() < name.len() {
        format!("{n}...")
    } else {
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(unsafe_name("word/document.xml").is_none());
        assert!(unsafe_name("../evil").is_some());
        assert!(unsafe_name("a/../../evil").is_some());
        assert!(unsafe_name("/etc/passwd").is_some());
        assert!(unsafe_name("C:/x").is_some());
        assert!(unsafe_name("a\\b").is_some());
        assert!(unsafe_name("a\u{0}b").is_some());
    }

    /// Local header offsets anywhere in the 64-bit range (ZIP64 extra
    /// field) are refused as a corrupt archive.
    #[test]
    fn zip64_local_offsets_out_of_range_are_refused() {
        let z = crate::document::tests::docs::zip(&[("a.xml", b"<a/>")]);
        let cd = z
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
            .expect("central directory");
        for local in [u64::MAX, u64::MAX - 10, 1 << 63] {
            // Central entry: local offset 0xFFFFFFFF + a ZIP64 extra field.
            let mut b = z[..cd].to_vec();
            let mut central = z[cd..].to_vec();
            let eocd = central
                .windows(4)
                .position(|w| w == b"PK\x05\x06")
                .expect("eocd");
            let mut tail = central.split_off(eocd);
            central[42..46].copy_from_slice(&u32::MAX.to_le_bytes());
            central[30..32].copy_from_slice(&12u16.to_le_bytes());
            let name_end = 46 + 5;
            let mut extra = 1u16.to_le_bytes().to_vec();
            extra.extend(8u16.to_le_bytes());
            extra.extend(local.to_le_bytes());
            central.splice(name_end..name_end, extra);
            tail[12..16].copy_from_slice(&(central.len() as u32).to_le_bytes());
            b.extend(&central);
            b.extend(&tail);
            let r = std::panic::catch_unwind(|| {
                crate::document::test_ctx(|cx| Archive::open(&b, cx).map(|a| a.entries.len()))
            });
            match r {
                Ok(Err(e)) => assert!(e.to_string().contains("local header"), "{e}"),
                Ok(Ok(n)) => panic!("accepted {n} entries"),
                Err(_) => panic!("panicked on local offset {local:#x}"),
            }
        }
    }
}
