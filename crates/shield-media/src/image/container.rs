//! Container walkers: PNG chunks, JPEG segments, GIF blocks, WebP RIFF
//! chunks, BMP file headers, TIFF IFD chains. They find text-bearing metadata (read into [`MetaSink`]),
//! structural oddities (appended data, polyglot markers, unknown chunks)
//! and the declared frame count, without decoding pixels.
//!
//! The walkers never fail: on malformed structure they stop and record a
//! `media.malformed_container` signal; whether the image is acceptable is
//! decided by the decoder.

use super::meta::{self, MetaSink};
use crate::sniff::{find, ImageType};
use crate::{Severity, Signal};

/// Largest decompressed size of one zTXt/iTXt chunk.
const MAX_INFLATE: usize = 1024 * 1024;
/// Most bytes decompressed from all zTXt/iTXt chunks of one PNG. Every
/// chunk used to inflate up to [`MAX_INFLATE`] whatever came before: a
/// 10 MiB PNG of ~1 KiB chunks (deflate reaches ~1000:1) meant ~10 GiB of
/// inflation and text cleanup in the container walk, which runs before
/// the first deadline check. Metadata is never forwarded; text past the
/// budget is reported as `media.metadata_truncated` like text past the
/// metadata text budget.
const MAX_INFLATE_TOTAL: usize = 4 * MAX_INFLATE;

#[derive(Debug, Default)]
pub(crate) struct ContainerInfo {
    /// Frames the container declares (APNG `acTL`, GIF image descriptors,
    /// WebP `ANMF` chunks); `None` when not animated / unknown.
    pub declared_frames: Option<u64>,
    /// Byte range after the end-of-image marker.
    pub trailing: Option<std::ops::Range<usize>>,
    pub signals: Vec<Signal>,
    /// The JPEG carries an MPF (multi-picture) index, so appended JPEGs are
    /// expected (camera depth maps, previews).
    pub mpf: bool,
}

pub(crate) fn walk(t: ImageType, b: &[u8], sink: &mut MetaSink) -> ContainerInfo {
    let mut info = ContainerInfo::default();
    match t {
        ImageType::Png => walk_png(b, sink, &mut info),
        ImageType::Jpeg => walk_jpeg(b, sink, &mut info),
        ImageType::Gif => walk_gif(b, sink, &mut info),
        ImageType::Webp => walk_webp(b, sink, &mut info),
        ImageType::Bmp => walk_bmp(b, &mut info),
        ImageType::Tiff => walk_tiff(b, sink, &mut info),
    }
    trailing_and_polyglot(b, sink, &mut info);
    info
}

fn malformed(info: &mut ContainerInfo, what: &str) {
    info.signals.push(Signal::new(
        "media.malformed_container",
        Severity::Low,
        format!("container structure: {what}"),
    ));
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn printable_tag(t: &[u8]) -> String {
    t.iter()
        .map(|&c| {
            if c.is_ascii_graphic() {
                char::from(c)
            } else {
                '?'
            }
        })
        .collect()
}

// ---------------------------------------------------------------- BMP

/// BMP: data after the size the file header declares is appended data.
fn walk_bmp(b: &[u8], info: &mut ContainerInfo) {
    let (Some(size), Some(off)) = (le32(b, 2), le32(b, 10)) else {
        return;
    };
    let (size, off) = (size as usize, off as usize);
    // Writers that leave bfSize at 0 (or set it wrongly) tell nothing.
    if size > off && size < b.len() {
        info.trailing = Some(size..b.len());
    }
}

// ---------------------------------------------------------------- TIFF

/// Most IFDs followed when counting TIFF pages.
const MAX_TIFF_IFDS: usize = 4096;

/// TIFF: text tags of the first IFDs (EXIF-style, see
/// [`meta::parse_exif`]), XMP (tag 700) of IFD0, and the number of pages
/// (IFD chain, loops stopped) as the declared frame count.
fn walk_tiff(b: &[u8], sink: &mut MetaSink, info: &mut ContainerInfo) {
    let be = b.starts_with(b"MM");
    let big = b.get(2..4) == Some(if be { &[0, 0x2b][..] } else { &[0x2b, 0][..] });
    let u16_at = |at: usize| -> Option<u16> {
        let s = b.get(at..at.checked_add(2)?)?;
        Some(if be {
            u16::from_be_bytes([s[0], s[1]])
        } else {
            u16::from_le_bytes([s[0], s[1]])
        })
    };
    let u32_at = |at: usize| -> Option<u32> {
        let s = b.get(at..at.checked_add(4)?)?;
        let a = [s[0], s[1], s[2], s[3]];
        Some(if be {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        })
    };
    let u64_at = |at: usize| -> Option<u64> {
        let s = b.get(at..at.checked_add(8)?)?;
        let a: [u8; 8] = s.try_into().ok()?;
        Some(if be {
            u64::from_be_bytes(a)
        } else {
            u64::from_le_bytes(a)
        })
    };
    if !big {
        meta::parse_exif(b, "tiff", sink);
    }
    let mut seen = std::collections::HashSet::new();
    let mut next = if big {
        u64_at(8)
    } else {
        u32_at(4).map(u64::from)
    };
    let mut pages = 0u64;
    while let Some(off) = next.filter(|&o| o != 0) {
        if !seen.insert(off) {
            malformed(info, "TIFF IFD chain loops");
            break;
        }
        if seen.len() > MAX_TIFF_IFDS {
            break;
        }
        let Ok(off) = usize::try_from(off) else { break };
        let (count, entry, after) = if big {
            let Some(n) = u64_at(off) else { break };
            let n = usize::try_from(n.min(1 << 16)).unwrap_or(0);
            (n, 20usize, off + 8 + n * 20)
        } else {
            let Some(n) = u16_at(off) else { break };
            let n = usize::from(n);
            (n, 12usize, off + 2 + n * 12)
        };
        if b.len() < after {
            malformed(info, "TIFF IFD runs past the end of the file");
            break;
        }
        pages += 1;
        if pages == 1 && !big {
            // XMP packet (tag 700, BYTE / UNDEFINED) of the first page.
            for i in 0..count {
                let e = off + 2 + i * entry;
                if u16_at(e) != Some(700) {
                    continue;
                }
                let (Some(n), Some(p)) = (u32_at(e + 4), u32_at(e + 8)) else {
                    break;
                };
                let (n, p) = (n as usize, p as usize);
                let data = if n <= 4 {
                    b.get(e + 8..e + 8 + n)
                } else {
                    b.get(p..p.saturating_add(n))
                };
                if let Some(d) = data {
                    meta::parse_xmp(d, "xmp", sink);
                }
            }
        }
        next = if big {
            u64_at(after)
        } else {
            u32_at(after).map(u64::from)
        };
    }
    if pages > 0 {
        info.declared_frames = Some(pages);
    }
}

// ---------------------------------------------------------------- PNG

fn walk_png(b: &[u8], sink: &mut MetaSink, info: &mut ContainerInfo) {
    let mut inflate_left = MAX_INFLATE_TOTAL;
    let mut p = 8usize;
    let mut unknown: Vec<String> = Vec::new();
    let mut chunks = 0u32;
    loop {
        let (Some(len), Some(ty)) = (be32(b, p), b.get(p + 4..p + 8)) else {
            malformed(info, "PNG ends without IEND");
            return;
        };
        let len = len as usize;
        let Some(data) = p.checked_add(8).and_then(|s| b.get(s..s.checked_add(len)?)) else {
            malformed(info, "PNG chunk runs past the end of the file");
            return;
        };
        chunks += 1;
        if chunks > 100_000 {
            malformed(info, "too many PNG chunks");
            return;
        }
        match ty {
            b"IEND" => {
                let end = p + 12 + len;
                if end < b.len() {
                    info.trailing = Some(end..b.len());
                }
                break;
            }
            b"tEXt" => {
                if let Some(z) = data.iter().position(|&c| c == 0) {
                    let key = meta::latin1(&data[..z]);
                    let text = meta::latin1(&data[z + 1..]);
                    sink.push("png", &format!("tEXt:{key}"), &text);
                }
            }
            b"zTXt" => {
                if let Some(z) = data.iter().position(|&c| c == 0) {
                    let key = meta::latin1(&data[..z]);
                    match data.get(z + 2..).map(|d| inflate(d, &mut inflate_left)) {
                        Some(Ok(Some(t))) => {
                            sink.push("png", &format!("zTXt:{key}"), &meta::latin1(&t));
                        }
                        Some(Ok(None)) => sink.truncated = true,
                        _ => malformed(info, "undecodable zTXt chunk"),
                    }
                }
            }
            b"iTXt" => png_itxt(data, sink, info, &mut inflate_left),
            b"eXIf" => meta::parse_exif(data, "exif", sink),
            b"acTL" => {
                if let Some(n) = be32(data, 0) {
                    info.declared_frames = Some(u64::from(n));
                }
            }
            b"IHDR" | b"PLTE" | b"IDAT" | b"tRNS" | b"cHRM" | b"gAMA" | b"iCCP" | b"sBIT"
            | b"sRGB" | b"bKGD" | b"hIST" | b"pHYs" | b"sPLT" | b"tIME" | b"fcTL" | b"fdAT"
            | b"cICP" | b"mDCV" | b"cLLI" => {}
            other => {
                if unknown.len() < 8 {
                    unknown.push(format!("{}({len} B)", printable_tag(other)));
                }
            }
        }
        p = p + 12 + len;
    }
    if !unknown.is_empty() {
        info.signals.push(Signal::new(
            "media.unknown_chunks",
            Severity::Low,
            format!("non-standard PNG chunks (stripped): {}", unknown.join(", ")),
        ));
    }
}

fn png_itxt(data: &[u8], sink: &mut MetaSink, info: &mut ContainerInfo, inflate_left: &mut usize) {
    let Some(z) = data.iter().position(|&c| c == 0) else {
        return;
    };
    let key = meta::latin1(&data[..z]);
    let (Some(&compressed), Some(_method)) = (data.get(z + 1), data.get(z + 2)) else {
        return;
    };
    let rest = data.get(z + 3..).unwrap_or_default();
    // language tag \0 translated keyword \0 text
    let Some(l) = rest.iter().position(|&c| c == 0) else {
        return;
    };
    let rest = &rest[l + 1..];
    let Some(k) = rest.iter().position(|&c| c == 0) else {
        return;
    };
    let translated = String::from_utf8_lossy(&rest[..k]).into_owned();
    let body = &rest[k + 1..];
    let text = if compressed == 1 {
        match inflate(body, inflate_left) {
            Ok(Some(t)) => t,
            Ok(None) => {
                sink.truncated = true;
                return;
            }
            Err(()) => {
                malformed(info, "undecodable iTXt chunk");
                return;
            }
        }
    } else {
        body.to_vec()
    };
    if key == "XML:com.adobe.xmp" {
        meta::parse_xmp(&text, "xmp", sink);
    } else {
        sink.push(
            "png",
            &format!("iTXt:{key}"),
            &String::from_utf8_lossy(&text),
        );
    }
    if !translated.trim().is_empty() {
        sink.push("png", &format!("iTXt:{key}:keyword"), &translated);
    }
}

/// Inflates a zlib text chunk within what is `left` of the PNG's budget
/// (charged). `Ok(None)`: the budget is used up (nothing decoded).
fn inflate(data: &[u8], left: &mut usize) -> Result<Option<Vec<u8>>, ()> {
    let limit = MAX_INFLATE.min(*left);
    if limit == 0 {
        return Ok(None);
    }
    let r = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(data, limit);
    // Charged whether or not the stream turns out to be corrupt.
    let produced = match &r {
        Ok(v) => v.len(),
        Err(e) => e.output.len(),
    };
    *left -= produced.min(*left);
    match r {
        Ok(v) => Ok(Some(v)),
        // Over the limit: keep what was decoded (it is only read for text).
        Err(e) if e.status == miniz_oxide::inflate::TINFLStatus::HasMoreOutput => {
            Ok(Some(e.output))
        }
        Err(_) => Err(()),
    }
}

// ---------------------------------------------------------------- JPEG

fn walk_jpeg(b: &[u8], sink: &mut MetaSink, info: &mut ContainerInfo) {
    let mut p = 2usize; // after SOI
    let mut guard = 0u32;
    loop {
        guard += 1;
        if guard > 100_000 {
            malformed(info, "too many JPEG segments");
            return;
        }
        // Markers may be preceded by fill bytes 0xFF.
        let Some(&ff) = b.get(p) else {
            malformed(info, "JPEG ends without EOI");
            return;
        };
        if ff != 0xff {
            malformed(info, "JPEG segment does not start with a marker");
            return;
        }
        while b.get(p + 1) == Some(&0xff) {
            p += 1;
        }
        let Some(&m) = b.get(p + 1) else {
            malformed(info, "JPEG ends inside a marker");
            return;
        };
        p += 2;
        match m {
            0xd9 => {
                if p < b.len() {
                    info.trailing = Some(p..b.len());
                }
                return;
            }
            0x01 | 0xd0..=0xd7 => continue, // no length
            _ => {}
        }
        let Some(len) = b
            .get(p..p + 2)
            .map(|s| usize::from(u16::from_be_bytes([s[0], s[1]])))
        else {
            malformed(info, "JPEG ends inside a segment header");
            return;
        };
        if len < 2 {
            malformed(info, "JPEG segment with invalid length");
            return;
        }
        let Some(data) = b.get(p + 2..p + len) else {
            malformed(info, "JPEG segment runs past the end of the file");
            return;
        };
        match m {
            0xe1 => {
                if data.starts_with(b"Exif\0\0") {
                    meta::parse_exif(data, "exif", sink);
                } else if let Some(x) = data.strip_prefix(b"http://ns.adobe.com/xap/1.0/\0") {
                    meta::parse_xmp(x, "xmp", sink);
                } else if let Some(x) = data.strip_prefix(b"http://ns.adobe.com/xmp/extension/\0") {
                    // GUID (32) + full length (4) + offset (4), then XMP.
                    if let Some(x) = x.get(40..) {
                        meta::parse_xmp(x, "xmp", sink);
                    }
                }
            }
            0xe2 if data.starts_with(b"MPF\0") => info.mpf = true,
            0xed => {
                if let Some(irb) = data.strip_prefix(b"Photoshop 3.0\0") {
                    meta::parse_photoshop_irb(irb, sink);
                }
            }
            0xfe => sink.push("jpeg-com", "COM", &meta::utf8_or_latin1(data)),
            _ => {}
        }
        p += len;
        if m == 0xda {
            // Entropy-coded data up to the next marker that is not a
            // stuffed 0xFF00 or a restart marker.
            loop {
                let Some(off) = b.get(p..).and_then(|s| s.iter().position(|&c| c == 0xff)) else {
                    malformed(info, "JPEG ends inside scan data");
                    return;
                };
                p += off;
                match b.get(p + 1) {
                    Some(0x00) | Some(0xd0..=0xd7) => p += 2,
                    Some(0xff) => p += 1,
                    Some(_) => break,
                    None => {
                        malformed(info, "JPEG ends inside scan data");
                        return;
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------- GIF

fn walk_gif(b: &[u8], sink: &mut MetaSink, info: &mut ContainerInfo) {
    let Some(&packed) = b.get(10) else {
        malformed(info, "GIF header truncated");
        return;
    };
    let mut p = 13usize;
    if packed & 0x80 != 0 {
        p += 3 * (1usize << ((packed & 0x07) + 1));
    }
    let mut frames = 0u64;
    let mut guard = 0u32;
    loop {
        guard += 1;
        if guard > 1_000_000 {
            malformed(info, "too many GIF blocks");
            return;
        }
        let Some(&intro) = b.get(p) else {
            malformed(info, "GIF ends without trailer");
            break;
        };
        match intro {
            0x3b => {
                if p + 1 < b.len() {
                    info.trailing = Some(p + 1..b.len());
                }
                break;
            }
            0x21 => {
                let Some(&label) = b.get(p + 1) else {
                    malformed(info, "GIF ends inside an extension");
                    break;
                };
                let Some((body, next)) = sub_blocks(b, p + 2) else {
                    malformed(info, "GIF extension runs past the end of the file");
                    break;
                };
                match label {
                    0xfe => sink.push("gif-comment", "Comment", &meta::utf8_or_latin1(&body)),
                    // Plain Text Extension: 12 bytes of grid geometry, then
                    // text that some decoders render.
                    0x01 => {
                        if let Some(t) = body.get(12..) {
                            sink.push("gif-comment", "PlainText", &meta::utf8_or_latin1(t));
                        }
                    }
                    // XMP-in-GIF stores the packet raw (the sub-block
                    // lengths are part of the text).
                    0xff if body.starts_with(b"XMP DataXMP") => {
                        let raw = raw_after_app_id(b, p + 2);
                        meta::parse_xmp(raw, "xmp", sink);
                    }
                    _ => {}
                }
                p = next;
            }
            0x2c => {
                frames += 1;
                let Some(&ipacked) = b.get(p + 9) else {
                    malformed(info, "GIF image descriptor truncated");
                    break;
                };
                p += 10;
                if ipacked & 0x80 != 0 {
                    p += 3 * (1usize << ((ipacked & 0x07) + 1));
                }
                p += 1; // LZW minimum code size
                let Some(next) = skip_sub_blocks(b, p) else {
                    malformed(info, "GIF image data runs past the end of the file");
                    break;
                };
                p = next;
            }
            _ => {
                malformed(info, "unknown GIF block");
                break;
            }
        }
    }
    if frames > 1 {
        info.declared_frames = Some(frames);
    }
}

/// Concatenated sub-blocks starting at `p` and the offset after the
/// terminator. Collects at most 1 MiB.
fn sub_blocks(b: &[u8], mut p: usize) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    loop {
        let n = usize::from(*b.get(p)?);
        if n == 0 {
            return Some((out, p + 1));
        }
        let d = b.get(p + 1..p + 1 + n)?;
        if out.len() < MAX_INFLATE {
            out.extend_from_slice(d);
        }
        p += 1 + n;
    }
}

fn skip_sub_blocks(b: &[u8], mut p: usize) -> Option<usize> {
    loop {
        let n = usize::from(*b.get(p)?);
        if n == 0 {
            return Some(p + 1);
        }
        p += 1 + n;
        if p > b.len() {
            return None;
        }
    }
}

/// Raw bytes of an application extension after its 11-byte identifier, up
/// to the XMP "magic trailer" (or 1 MiB).
fn raw_after_app_id(b: &[u8], p: usize) -> &[u8] {
    let start = (p + 1 + 11).min(b.len());
    let rest = &b[start..];
    let end = find(rest, b"<?xpacket end")
        .map(|n| (n + 64).min(rest.len()))
        .unwrap_or(rest.len().min(MAX_INFLATE));
    &rest[..end]
}

// ---------------------------------------------------------------- WebP

fn walk_webp(b: &[u8], sink: &mut MetaSink, info: &mut ContainerInfo) {
    let Some(riff) = le32(b, 4) else { return };
    let end = (riff as usize).saturating_add(8);
    if end < b.len() {
        info.trailing = Some(end..b.len());
    }
    let end = end.min(b.len());
    let mut p = 12usize;
    let mut frames = 0u64;
    let mut unknown: Vec<String> = Vec::new();
    let mut guard = 0u32;
    while p + 8 <= end {
        guard += 1;
        if guard > 100_000 {
            malformed(info, "too many WebP chunks");
            break;
        }
        let ty = &b[p..p + 4];
        let Some(len) = le32(b, p + 4).map(|l| l as usize) else {
            break;
        };
        let Some(data) = b.get(p + 8..(p + 8).saturating_add(len).min(end)) else {
            break;
        };
        if data.len() < len {
            malformed(info, "WebP chunk runs past the end of the file");
        }
        match ty {
            b"EXIF" => meta::parse_exif(data, "exif", sink),
            b"XMP " => meta::parse_xmp(data, "xmp", sink),
            b"ANMF" => frames += 1,
            b"VP8 " | b"VP8L" | b"VP8X" | b"ALPH" | b"ANIM" | b"ICCP" => {}
            other => {
                if unknown.len() < 8 {
                    unknown.push(format!("{}({len} B)", printable_tag(other)));
                }
            }
        }
        p = p + 8 + len + (len & 1);
    }
    if frames > 1 {
        info.declared_frames = Some(frames);
    }
    if !unknown.is_empty() {
        info.signals.push(Signal::new(
            "media.unknown_chunks",
            Severity::Low,
            format!(
                "non-standard WebP chunks (stripped): {}",
                unknown.join(", ")
            ),
        ));
    }
}

// ------------------------------------------------- trailing / polyglot

/// Markers of other formats or active content.
const ACTIVE_MARKERS: &[(&[u8], &str)] = &[
    (b"<script", "HTML script"),
    (b"<html", "HTML"),
    (b"<svg", "SVG"),
    (b"<?php", "PHP"),
    (b"javascript:", "javascript: URL"),
];

const FILE_MAGIC: &[(&[u8], &str)] = &[
    (b"%PDF-", "PDF"),
    (b"PK\x03\x04", "ZIP/Office"),
    (b"%!PS", "PostScript"),
    (b"\x7fELF", "ELF executable"),
    (b"MZ", "Windows executable"),
    (b"#!", "script"),
    (b"Rar!", "RAR"),
    (b"7z\xbc\xaf", "7-Zip"),
];

fn trailing_and_polyglot(b: &[u8], sink: &mut MetaSink, info: &mut ContainerInfo) {
    let mut found: Vec<&str> = Vec::new();
    // Active-content markers anywhere (case-insensitive, anchored on '<' /
    // 'j' so the scan stays linear and cheap).
    for (i, &c) in b.iter().enumerate() {
        if c != b'<' && c != b'j' && c != b'J' {
            continue;
        }
        for (m, name) in ACTIVE_MARKERS {
            if b.len() - i >= m.len()
                && b[i..i + m.len()].eq_ignore_ascii_case(m)
                && !found.contains(name)
            {
                found.push(name);
            }
        }
    }
    if let Some(r) = info.trailing.clone() {
        let t = &b[r.clone()];
        let appended_jpeg = info.mpf && t.starts_with(b"\xff\xd8\xff");
        for (m, name) in FILE_MAGIC {
            if t.starts_with(m) || (m.len() >= 4 && find(t, m).is_some()) {
                found.push(name);
            }
        }
        if !appended_jpeg && t.iter().any(|&c| c != 0) {
            info.signals.push(Signal::new(
                "media.trailing_data",
                Severity::Medium,
                format!("{} bytes after the end of the image (stripped)", t.len()),
            ));
        } else if appended_jpeg {
            info.signals.push(Signal::new(
                "media.trailing_data",
                Severity::Low,
                format!(
                    "{} bytes of MPF secondary images after the end of the image (stripped)",
                    t.len()
                ),
            ));
        }
        // Appended readable text goes to the detectors as well.
        let sample = &t[..t.len().min(256 * 1024)];
        if let Ok(s) = std::str::from_utf8(sample) {
            let printable = s
                .chars()
                .filter(|c| !c.is_control() || c.is_whitespace())
                .count();
            if printable * 10 >= s.chars().count() * 9 {
                sink.push("trailer", "appended", s);
            }
        }
    }
    if !found.is_empty() {
        found.dedup();
        info.signals.push(Signal::new(
            "media.polyglot",
            Severity::Medium,
            format!(
                "markers of other formats inside the image (stripped by re-encoding): {}",
                found.join(", ")
            ),
        ));
    }
}
