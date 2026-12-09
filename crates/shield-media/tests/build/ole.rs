//! Compound-file (OLE) builders for tests: a generic CFB writer and a
//! minimal HWP 5 document. Shared by unit and integration tests.
#![allow(dead_code)]

use std::io::Write;

/// A compound file with the given streams (`/storage/stream` paths).
pub fn cfb_file(streams: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut cf = cfb::CompoundFile::create(std::io::Cursor::new(Vec::new())).expect("cfb");
    for (path, data) in streams {
        let p = std::path::Path::new(path);
        if let Some(parent) = p.parent() {
            if parent != std::path::Path::new("/") {
                cf.create_storage_all(parent).expect("storage");
            }
        }
        cf.create_stream(p)
            .expect("stream")
            .write_all(data)
            .expect("write");
    }
    cf.flush().expect("flush");
    cf.into_inner().into_inner()
}

/// One HWP record.
pub fn hwp_rec(tag: u16, level: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let head = u32::from(tag) | u32::from(level) << 10;
    if data.len() < 0xFFF {
        out.extend_from_slice(&(head | (data.len() as u32) << 20).to_le_bytes());
    } else {
        out.extend_from_slice(&(head | 0xFFF << 20).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    }
    out.extend_from_slice(data);
    out
}

/// An uncompressed HWP 5 file with one paragraph of `text` (may be empty)
/// and `bins` as embedded `BinData` pictures (`(extension, bytes)`).
pub fn hwp(text: &str, bins: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut shape = vec![0u8; 72];
    shape[14..21].fill(100);
    shape[28..35].fill(100);
    shape[42..46].copy_from_slice(&1000i32.to_le_bytes());
    shape[60..64].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let mut docinfo = hwp_rec(0x15, 0, &shape);
    let mut extra = Vec::new();
    for (k, (ext, data)) in bins.iter().enumerate() {
        let id = k as u16 + 1;
        let mut d = 0x0021u16.to_le_bytes().to_vec();
        d.extend_from_slice(&id.to_le_bytes());
        let u: Vec<u16> = ext.encode_utf16().collect();
        d.extend_from_slice(&(u.len() as u16).to_le_bytes());
        for x in u {
            d.extend_from_slice(&x.to_le_bytes());
        }
        docinfo.extend(hwp_rec(0x12, 1, &d));
        extra.push((format!("/BinData/BIN{id:04X}.{ext}"), data.clone()));
    }
    let mut section = Vec::new();
    if !text.is_empty() {
        let mut t: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        t.extend_from_slice(&13u16.to_le_bytes());
        section.extend(hwp_rec(0x42, 0, &[0u8; 22]));
        section.extend(hwp_rec(0x43, 1, &t));
        let mut shapes = 0u32.to_le_bytes().to_vec();
        shapes.extend_from_slice(&0u32.to_le_bytes());
        section.extend(hwp_rec(0x44, 1, &shapes));
    }
    let mut head = b"HWP Document File".to_vec();
    head.resize(32, 0);
    head.extend_from_slice(&0x0503_0000u32.to_le_bytes());
    head.extend_from_slice(&0u32.to_le_bytes());
    head.resize(256, 0);
    let mut streams: Vec<(String, Vec<u8>)> = vec![
        ("/FileHeader".into(), head),
        ("/DocInfo".into(), docinfo),
        ("/BodyText/Section0".into(), section),
    ];
    streams.extend(extra);
    let refs: Vec<(&str, Vec<u8>)> = streams
        .iter()
        .map(|(p, d)| (p.as_str(), d.clone()))
        .collect();
    cfb_file(&refs)
}
