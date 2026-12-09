//! Outlook message (MS-OXMSG) builder for tests, on the CFB writer of
//! `ole.rs` (include both).
#![allow(dead_code)]

use super::ole::cfb_file;

/// A message to build.
#[derive(Default)]
pub struct Msg<'a> {
    pub subject: &'a str,
    pub from: (&'a str, &'a str),
    /// `(name, address, type)`: 1 To, 2 Cc, 3 Bcc.
    pub recipients: Vec<(&'a str, &'a str, u32)>,
    pub plain: Option<&'a str>,
    pub html: Option<&'a [u8]>,
    /// Raw RTF, stored compressed (LZFu, literals only).
    pub rtf: Option<&'a [u8]>,
    /// Message code page (`PidTagMessageCodepage`) for 8-bit strings.
    pub codepage: Option<u32>,
    /// 8-bit (`001E`) subject in `codepage` instead of UTF-16.
    pub subject_8bit: Option<&'a [u8]>,
    pub attachments: Vec<Att<'a>>,
}

pub enum Att<'a> {
    File {
        name: &'a str,
        mime: &'a str,
        data: Vec<u8>,
    },
    Message(Box<Msg<'a>>),
    Link(&'a str),
    Ole,
}

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// LZFu-compressed RTF using literals only (MS-OXRTFCP), with an end
/// marker.
pub fn lzfu(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut wpos = 207usize;
    let mut i = 0usize;
    loop {
        let mut control = 0u8;
        let mut group = Vec::new();
        let mut done = false;
        for bit in 0..8 {
            if i < data.len() {
                group.push(data[i]);
                i += 1;
                wpos = (wpos + 1) % 4096;
            } else {
                control |= 1 << bit;
                group.extend_from_slice(&((wpos as u16) << 4).to_be_bytes());
                done = true;
                break;
            }
        }
        out.push(control);
        out.extend_from_slice(&group);
        if done {
            break;
        }
    }
    let mut h = Vec::new();
    h.extend_from_slice(&((out.len() + 12) as u32).to_le_bytes());
    h.extend_from_slice(&(data.len() as u32).to_le_bytes());
    h.extend_from_slice(b"LZFu");
    h.extend_from_slice(&0u32.to_le_bytes());
    h.extend_from_slice(&out);
    h
}

fn props(header: usize, ints: &[(u16, u32)]) -> Vec<u8> {
    let mut b = vec![0u8; header];
    for &(id, v) in ints {
        b.extend_from_slice(&((u32::from(id) << 16) | 0x0003).to_le_bytes());
        b.extend_from_slice(&6u32.to_le_bytes());
        b.extend_from_slice(&v.to_le_bytes());
        b.extend_from_slice(&[0u8; 4]);
    }
    b
}

fn push(out: &mut Vec<(String, Vec<u8>)>, base: &str, name: &str, data: Vec<u8>) {
    let p = if base.is_empty() {
        format!("/{name}")
    } else {
        format!("{base}/{name}")
    };
    out.push((p, data));
}

fn streams(m: &Msg<'_>, base: &str, top: bool, out: &mut Vec<(String, Vec<u8>)>) {
    let mut ints = Vec::new();
    if let Some(cp) = m.codepage {
        ints.push((0x3FFD, cp));
    }
    push(
        out,
        base,
        "__properties_version1.0",
        props(if top { 32 } else { 24 }, &ints),
    );
    let s = |id: u16| format!("__substg1.0_{id:04X}001F");
    match m.subject_8bit {
        Some(b) => {
            let mut v = b.to_vec();
            v.push(0);
            push(out, base, "__substg1.0_0037001E", v);
        }
        None => push(out, base, &s(0x0037), utf16z(m.subject)),
    }
    push(out, base, &s(0x0C1A), utf16z(m.from.0));
    push(out, base, &s(0x5D01), utf16z(m.from.1));
    if let Some(p) = m.plain {
        push(out, base, &s(0x1000), utf16z(p));
    }
    if let Some(h) = m.html {
        push(out, base, "__substg1.0_10130102", h.to_vec());
    }
    if let Some(r) = m.rtf {
        push(out, base, "__substg1.0_10090102", lzfu(r));
    }
    for (k, (name, addr, t)) in m.recipients.iter().enumerate() {
        let st = format!("{base}/__recip_version1.0_#{k:08X}");
        out.push((
            format!("{st}/__properties_version1.0"),
            props(8, &[(0x0C15, *t)]),
        ));
        out.push((format!("{st}/{}", s(0x3001)), utf16z(name)));
        out.push((format!("{st}/{}", s(0x39FE)), utf16z(addr)));
    }
    for (k, a) in m.attachments.iter().enumerate() {
        let st = format!("{base}/__attach_version1.0_#{k:08X}");
        match a {
            Att::File { name, mime, data } => {
                out.push((
                    format!("{st}/__properties_version1.0"),
                    props(8, &[(0x3705, 1)]),
                ));
                out.push((format!("{st}/{}", s(0x3707)), utf16z(name)));
                out.push((format!("{st}/{}", s(0x370E)), utf16z(mime)));
                out.push((format!("{st}/__substg1.0_37010102"), data.clone()));
            }
            Att::Message(inner) => {
                out.push((
                    format!("{st}/__properties_version1.0"),
                    props(8, &[(0x3705, 5)]),
                ));
                out.push((format!("{st}/{}", s(0x3001)), utf16z(inner.subject)));
                streams(inner, &format!("{st}/__substg1.0_3701000D"), false, out);
            }
            Att::Link(path) => {
                out.push((
                    format!("{st}/__properties_version1.0"),
                    props(8, &[(0x3705, 2)]),
                ));
                out.push((format!("{st}/{}", s(0x3707)), utf16z("linked.docx")));
                out.push((format!("{st}/{}", s(0x370D)), utf16z(path)));
            }
            Att::Ole => {
                out.push((
                    format!("{st}/__properties_version1.0"),
                    props(8, &[(0x3705, 6)]),
                ));
                out.push((format!("{st}/{}", s(0x3707)), utf16z("object.bin")));
                out.push((
                    format!("{st}/__substg1.0_3701000D/\u{1}Ole10Native"),
                    b"\x10\0\0\0MZ payload".to_vec(),
                ));
            }
        }
    }
}

/// The message as a compound file.
pub fn build(m: &Msg<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    streams(m, "", true, &mut out);
    out.push((
        "/__nameid_version1.0/__substg1.0_00020102".into(),
        Vec::new(),
    ));
    let refs: Vec<(&str, Vec<u8>)> = out.iter().map(|(p, d)| (p.as_str(), d.clone())).collect();
    cfb_file(&refs)
}
