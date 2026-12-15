//! Word binary documents: Word 97-2003 (MS-DOC) and Word 6.0 / 95.
//!
//! * FIB: Word 97 and later (`wIdent` 0xA5EC, `nFib` >= 0xC1), Word 6.0 /
//!   95 (`wIdent` 0xA5DC, `nFib` 101-105); encrypted (RC4 / CryptoAPI)
//!   and XOR-obfuscated documents are refused. Word 6 / 95 keep their
//!   tables in the `WordDocument` stream: text through the piece table
//!   when the file was fast-saved (`fComplex`), else contiguous from
//!   `fcMin`; all text is 8-bit in the code page of the document language
//!   (FIB `lid`; `chse` 256 = Mac Roman), double-byte code pages
//!   included; character formatting uses the 1-byte sprms of Word 6
//!   (`sprmCFVanish` 92, `sprmCFRMarkDel` 65, `sprmCIco` 98, `sprmCHps`
//!   99, `sprmCSizePos` 95) with 2-byte bin-table page numbers. Pictures
//!   of Word 6 / 95 files (PICF data in the main stream) are not read
//!   (`doc.image_not_inspected`).
//! * Text: the piece table (CLX in the table stream) maps every character
//!   position to 8-bit ("compressed", windows-1252) or UTF-16 bytes of the
//!   `WordDocument` stream. The whole CP space is read and split into body,
//!   footnotes, headers / footers, comments, endnotes and text boxes; field
//!   instructions are kept and checked (DDE -> `doc.dde`, remote INCLUDE*
//!   -> `doc.external_field`, HYPERLINK to local / network paths ->
//!   `doc.external_reference`).
//! * Character formatting (CHPX FKPs): hidden (`sprmCFVanish`), white
//!   without shading / highlight, and smaller than 2 pt runs are
//!   `doc.hidden_text` (white text inside table cells, whose shading Shield
//!   does not read, is Medium); deleted revision text is counted as
//!   `doc.tracked_deletions`. Styles are not resolved.
//! * Pictures: PNG / JPEG BLIPs in the `Data` and `WordDocument` streams
//!   are OCR'd; the descriptions (alternative text) of pictures and
//!   drawing objects (`DggInfo`) and the comment authors
//!   (`GrpXstAtnOwners`) are extracted (Word 97 and later).

use super::{
    blips, descriptions_section, i32_at, local_path, ocr_pictures, refuse, shape_descriptions,
    u16_at, u32_at, utf16le, Ole,
};
use crate::document::{rtf, Ctx, Doc, Section};
use crate::{MediaError, MediaKind, Severity, TextSource};

const MIME: &str = "application/msword";

fn bad(why: &str) -> MediaError {
    MediaError::decode(MediaKind::Document, format!("DOC: {why}"))
}

/// Formatting of a character run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Props {
    vanish: bool,
    deleted: bool,
    white: bool,
    tiny: bool,
}

/// Operand size of a sprm (MS-DOC 2.2.5.1); `None` = variable.
fn operand_len(sprm: u16) -> Option<usize> {
    Some(match sprm >> 13 {
        0 | 1 => 1,
        2 | 4 | 5 => 2,
        3 => 4,
        7 => 3,
        _ => return None,
    })
}

/// Character properties from a CHPX grpprl.
fn chpx_props(g: &[u8]) -> Props {
    let mut p = Props::default();
    let mut white = false;
    let mut background = false;
    let mut i = 0usize;
    while let Some(sprm) = u16_at(g, i) {
        i += 2;
        let (len, at) = match operand_len(sprm) {
            Some(n) => (n, i),
            None => {
                let Some(&n) = g.get(i) else { break };
                (usize::from(n), i + 1)
            }
        };
        let op = g.get(at..at + len).unwrap_or(&[]);
        let b0 = op.first().copied().unwrap_or(0);
        match sprm {
            // sprmCFVanish.
            0x083C => p.vanish = b0 == 1 || b0 == 0x81,
            0x0800 => p.deleted = b0 == 1 || b0 == 0x81,
            0x2A42 => white = b0 == 8,
            0x6870 => {
                let cv = u32_at(op, 0).unwrap_or(0);
                white = cv & 0xFF00_0000 == 0 && cv & 0x00FF_FFFF == 0x00FF_FFFF;
            }
            0x4A43 => p.tiny = u16_at(op, 0).is_some_and(|hps| hps < 4),
            0x2A0C => background |= b0 != 0 && b0 != 8,
            0xCA71 => {
                // SHDOperand: cb, cvFore, cvBack, ipat.
                let back = u32_at(op, 4).unwrap_or(0xFF00_0000);
                background |= back & 0xFF00_0000 == 0 && back & 0x00FF_FFFF != 0x00FF_FFFF;
            }
            _ => {}
        }
        i = at + len;
    }
    p.white = white && !background;
    p
}

/// Operand length of a Word 6 / 95 one-byte sprm (character sprms and
/// the few others a CHPX may hold); `None` = variable (a length byte
/// follows), `Err` = unknown (the rest of the grpprl is not read).
fn old_sprm_len(s: u8) -> Result<Option<usize>, ()> {
    Ok(Some(match s {
        0 | 83 => 0,
        65..=67 | 71 | 75 | 85..=92 | 94 | 98 | 100 | 102 | 104 | 117 | 118 => 1,
        69 | 72 | 80 | 93 | 96 | 97 | 99 | 101 | 107 | 109..=112 => 2,
        73 | 95 => 3,
        70 => 4,
        68 | 74 | 77 | 79 | 81 | 82 | 103 | 105 | 106 | 108 | 113 | 115 | 116 => return Ok(None),
        _ => return Err(()),
    }))
}

/// Character properties from a Word 6 / 95 CHPX grpprl (one-byte sprms).
fn chpx_props_95(g: &[u8]) -> Props {
    let mut p = Props::default();
    let mut i = 0usize;
    while let Some(&s) = g.get(i) {
        i += 1;
        let len = match old_sprm_len(s) {
            Ok(Some(n)) => n,
            Ok(None) => {
                let Some(&n) = g.get(i) else { break };
                i += 1;
                usize::from(n)
            }
            Err(()) => break,
        };
        let op = g.get(i..i + len).unwrap_or(&[]);
        let b0 = op.first().copied().unwrap_or(0);
        match s {
            92 => p.vanish = b0 == 1 || b0 == 0x81,
            65 => p.deleted = b0 == 1 || b0 == 0x81,
            // ico 8 = white; Word 6 has no character shading.
            98 => p.white = b0 & 0x1F == 8,
            99 => p.tiny = u16_at(op, 0).is_some_and(|hps| hps < 4),
            95 if b0 != 0 => p.tiny = b0 < 4,
            _ => {}
        }
        i += len;
    }
    p
}

/// CHPX runs `(fc start, fc end, props)` from the PlcBteChpx (4-byte page
/// numbers for Word 97, 2-byte for Word 6 / 95).
fn chpx_runs(
    word: &[u8],
    plc: &[u8],
    word95: bool,
    cx: &mut Ctx<'_>,
) -> Result<Vec<(u32, u32, Props)>, MediaError> {
    let mut runs = Vec::new();
    if plc.len() < 8 {
        return Ok(runs);
    }
    let pn_size = if word95 { 2 } else { 4 };
    let n = ((plc.len() - 4) / (4 + pn_size)).min(65_536);
    for k in 0..n {
        cx.tick("doc:chpx")?;
        let at = (n + 1) * 4 + k * pn_size;
        let pn = if word95 {
            u16_at(plc, at).map(u32::from)
        } else {
            u32_at(plc, at)
        };
        let Some(pn) = pn else {
            break;
        };
        let at = ((pn & 0x3F_FFFF) as usize).saturating_mul(512);
        let Some(fkp) = word.get(at..at + 512) else {
            continue;
        };
        let crun = usize::from(fkp[511]).min(101);
        for r in 0..crun {
            let (Some(start), Some(end)) = (u32_at(fkp, r * 4), u32_at(fkp, r * 4 + 4)) else {
                break;
            };
            let off = usize::from(*fkp.get(4 * (crun + 1) + r).unwrap_or(&0)) * 2;
            let props = if off == 0 || off >= 511 {
                Props::default()
            } else {
                let cb = usize::from(fkp[off]);
                let g = fkp.get(off + 1..(off + 1 + cb).min(511)).unwrap_or(&[]);
                if word95 {
                    chpx_props_95(g)
                } else {
                    chpx_props(g)
                }
            };
            if props != Props::default() && end > start && runs.len() < 1 << 20 {
                runs.push((start, end, props));
            }
        }
    }
    runs.sort_by_key(|r| r.0);
    Ok(runs)
}

fn props_at(runs: &[(u32, u32, Props)], fc: u32) -> Props {
    let i = runs.partition_point(|r| r.0 <= fc);
    i.checked_sub(1)
        .map(|i| runs[i])
        .filter(|r| fc < r.1)
        .map_or_else(Props::default, |r| r.2)
}

/// Document text parts in CP order.
const PARTS: [&str; 8] = [
    "body",
    "footnotes",
    "headers and footers",
    "macro text",
    "comments",
    "endnotes",
    "text boxes",
    "header text boxes",
];

/// Checks a field instruction (shared DOCX checks plus HYPERLINK targets).
fn check_instruction(instr: &str, cx: &mut Ctx<'_>) {
    crate::document::ooxml::check_field(instr, "WordDocument", cx);
    let t = instr.trim();
    let mut words = t.split_whitespace();
    if words
        .next()
        .is_some_and(|w| w.eq_ignore_ascii_case("HYPERLINK"))
    {
        let rest = t["HYPERLINK".len()..].trim();
        let target = rest
            .strip_prefix('"')
            .and_then(|r| r.split('"').next())
            .unwrap_or_else(|| rest.split_whitespace().next().unwrap_or(""));
        let target = target.replace("\\\\", "\\");
        if local_path(&target) {
            cx.signal(
                "doc.external_reference",
                Severity::High,
                format!(
                    "hyperlink to a local / network path {}",
                    crate::document::zip::short(&target)
                ),
            );
        }
    }
}

/// Code page of Word 6 / 95 8-bit text from the FIB language id.
fn lid_codepage(lid: u16) -> i64 {
    match (lid & 0x3FF, lid) {
        (_, 0x0C1A | 0x1C1A) => 1251,
        (0x19 | 0x22 | 0x23 | 0x02 | 0x2F | 0x3F | 0x40 | 0x44 | 0x50, _) => 1251,
        (0x08, _) => 1253,
        (0x1F | 0x2C | 0x43, _) => 1254,
        (0x0D, _) => 1255,
        (0x01 | 0x29 | 0x20, _) => 1256,
        (0x25..=0x27, _) => 1257,
        (0x2A, _) => 1258,
        (0x1E, _) => 874,
        (0x11, _) => 932,
        (0x12, _) => 949,
        (0x04, 0x0404 | 0x0C04 | 0x1404) => 950,
        (0x04, _) => 936,
        (0x05 | 0x15 | 0x0E | 0x1B | 0x24 | 0x18 | 0x1C | 0x1A, _) => 1250,
        _ => 1252,
    }
}

/// Characters `(fc, UTF-16 unit)` of 8-bit Word 6 / 95 text at `at`
/// (`len` bytes, fc = byte offset), decoded in `enc` (double-byte pairs
/// carry the fc of their lead byte).
fn eight_bit(
    word: &[u8],
    at: usize,
    len: usize,
    enc: &'static encoding_rs::Encoding,
    out: &mut Vec<(u32, u16)>,
) -> Result<(), MediaError> {
    let bytes = word
        .get(at..at.saturating_add(len))
        .ok_or_else(|| bad("piece outside the stream"))?;
    let mut i = 0usize;
    let mut buf = [0u16; 2];
    while i < bytes.len() {
        let b = bytes[i];
        let n = if b >= 0x80
            && i + 1 < bytes.len()
            && crate::document::encoding::is_lead_byte(enc, b)
        {
            2
        } else {
            1
        };
        let fc = u32::try_from(at + i).unwrap_or(u32::MAX);
        let ch = if b < 0x80 {
            char::from(b)
        } else {
            enc.decode_without_bom_handling(&bytes[i..i + n])
                .0
                .chars()
                .next()
                .unwrap_or('\u{FFFD}')
        };
        for u in ch.encode_utf16(&mut buf).iter() {
            out.push((fc, *u));
        }
        i += n;
    }
    Ok(())
}

pub(super) fn extract(cx: &mut Ctx<'_>, ole: &mut Ole<'_>) -> Result<Doc, MediaError> {
    let word = ole.read("WordDocument", cx)?;
    let ident = u16_at(&word, 0).unwrap_or(0);
    let nfib = u16_at(&word, 2).unwrap_or(0);
    if ident != 0xA5EC && ident != 0xA5DC && ident != 0xA699 && ident != 0xA697 {
        return Err(bad("not a Word document (FIB identifier)"));
    }
    let word95 = ident == 0xA5DC && (101..=105).contains(&nfib);
    if !word95 && (ident != 0xA5EC || nfib < 0x00C1) {
        return Err(refuse(
            MIME,
            "this Word version is not supported (Word 6.0 / 95 and Word 97 and later only)",
        ));
    }
    let flags = u16_at(&word, 0x0A).unwrap_or(0);
    if flags & 0x0100 != 0 {
        return Err(refuse(
            MIME,
            "password-protected (encrypted or obfuscated) Word documents cannot be inspected",
        ));
    }
    // Word 6 / 95: one stream; the 8-bit code page of the language.
    let (table, ccp, blob, enc) = if word95 {
        let ccp: Vec<u32> = (0..8)
            .map(|k| i32_at(&word, 0x34 + k * 4).unwrap_or(0).max(0) as u32)
            .collect();
        let cp = if u16_at(&word, 0x14) == Some(256) {
            10000
        } else {
            lid_codepage(u16_at(&word, 6).unwrap_or(0x0409))
        };
        let enc = crate::document::encoding::for_codepage(cp).unwrap_or(encoding_rs::WINDOWS_1252);
        cx.codepage = Some(enc);
        (word.clone(), ccp, 0x58usize, Some(enc))
    } else {
        let table_name = if flags & 0x0200 != 0 {
            "1Table"
        } else {
            "0Table"
        };
        let table = ole.read(table_name, cx)?;
        // FibRgLw97: CP counts; FibRgFcLcb97: CLX and CHPX bin table.
        let csw = usize::from(u16_at(&word, 32).unwrap_or(14));
        let lw = 32 + 2 + csw * 2;
        let cslw = usize::from(u16_at(&word, lw).unwrap_or(22));
        let rglw = lw + 2;
        let ccp: Vec<u32> = (3..=10)
            .map(|k| i32_at(&word, rglw + k * 4).unwrap_or(0).max(0) as u32)
            .collect();
        (table, ccp, rglw + cslw * 4 + 2, None)
    };
    let pair = |k: usize| -> (usize, usize) {
        (
            u32_at(&word, blob + k * 8).unwrap_or(0) as usize,
            u32_at(&word, blob + k * 8 + 4).unwrap_or(0) as usize,
        )
    };
    let (fc_clx, lcb_clx) = pair(33);
    let (fc_chpx, lcb_chpx) = pair(12);
    let total: u64 = ccp.iter().map(|&c| u64::from(c)).sum();
    // A Word 6 / 95 file that was not fast-saved has no piece table: the
    // text runs from fcMin.
    let synthetic;
    let plc: &[u8] = if word95 && flags & 0x0004 == 0 {
        let fc_min = u32_at(&word, 0x18).unwrap_or(0);
        let n = u32::try_from(total).unwrap_or(u32::MAX);
        let mut p = Vec::with_capacity(16);
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&n.to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(&fc_min.to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        synthetic = p;
        &synthetic
    } else {
        let clx = table
            .get(fc_clx..fc_clx.saturating_add(lcb_clx))
            .ok_or_else(|| bad("CLX outside the table stream"))?;
        // Skip Prc entries, find the Pcdt.
        let mut i = 0usize;
        loop {
            cx.tick("doc:clx")?;
            match clx.get(i) {
                Some(1) => {
                    let cb = u16_at(clx, i + 1).unwrap_or(0) as i16;
                    i = i.saturating_add(3 + cb.max(0) as usize);
                }
                Some(2) => {
                    let lcb = u32_at(clx, i + 1).unwrap_or(0) as usize;
                    break clx
                        .get(i + 5..(i + 5).saturating_add(lcb))
                        .ok_or_else(|| bad("truncated piece table"))?;
                }
                _ => return Err(bad("malformed CLX")),
            }
        }
    };
    if plc.len() < 16 {
        return Err(bad("empty piece table"));
    }
    let n = (plc.len() - 4) / 12;
    let runs = chpx_runs(
        &word,
        table
            .get(fc_chpx..fc_chpx.saturating_add(lcb_chpx))
            .unwrap_or(&[]),
        word95,
        cx,
    )?;
    // Characters with their FC, in CP order.
    let mut chars: Vec<(u32, u16)> = Vec::new();
    for k in 0..n {
        cx.tick("doc:pieces")?;
        let (Some(cp0), Some(cp1)) = (u32_at(plc, k * 4), u32_at(plc, k * 4 + 4)) else {
            break;
        };
        if u64::from(cp0) >= total {
            break;
        }
        let len = cp1.saturating_sub(cp0).min((total - u64::from(cp0)) as u32) as usize;
        let pcd = (n + 1) * 4 + k * 8;
        let fc_raw = u32_at(plc, pcd + 2).unwrap_or(0);
        let compressed = fc_raw & 0x4000_0000 != 0;
        let fc = fc_raw & 0x3FFF_FFFF;
        if chars.len() + len > word.len() {
            return Err(bad("piece table larger than the document"));
        }
        // Text beyond what can be forwarded is not read (the forwarded text
        // is cut at max_text_bytes anyway; finish() reports the cut).
        let cap = cx.cfg.max_text_bytes.saturating_mul(2);
        if chars.len() >= cap {
            break;
        }
        let len = len.min(cap - chars.len());
        if let Some(enc) = enc {
            // Word 6 / 95: fc is a byte offset of 8-bit text.
            let at = if compressed {
                (fc / 2) as usize
            } else {
                fc as usize
            };
            eight_bit(&word, at, len, enc, &mut chars)?;
        } else if compressed {
            let at = (fc / 2) as usize;
            let bytes = word
                .get(at..at + len)
                .ok_or_else(|| bad("piece outside the stream"))?;
            for (j, &b) in bytes.iter().enumerate() {
                let c = rtf::cp1252(b) as u32;
                chars.push((fc / 2 + j as u32, c.min(0xFFFF) as u16));
            }
        } else {
            let at = fc as usize;
            let bytes = word
                .get(at..at + 2 * len)
                .ok_or_else(|| bad("piece outside the stream"))?;
            for (j, c) in bytes.as_chunks::<2>().0.iter().enumerate() {
                chars.push((fc + 2 * j as u32, u16::from_le_bytes([c[0], c[1]])));
            }
        }
    }

    // Walk the characters: specials, fields, hidden runs, parts.
    let mut parts: Vec<String> = vec![String::new(); PARTS.len()];
    let bounds: Vec<u64> = ccp
        .iter()
        .scan(0u64, |acc, &c| {
            *acc += u64::from(c);
            Some(*acc)
        })
        .collect();
    // Open fields: (instruction, past the separator).
    let mut fields: Vec<(String, bool)> = Vec::new();
    let mut deleted = 0usize;
    // Hidden characters of the current paragraph / cell, decided at its end.
    let mut seg: Vec<(&'static str, usize)> = Vec::new();
    let flush_seg =
        |seg: &mut Vec<(&'static str, usize)>, in_cell: bool, part: usize, cx: &mut Ctx<'_>| {
            for (why, cnt) in seg.drain(..) {
                if why == "white text" && in_cell {
                    cx.hidden_content.add(
                        "white text in a table cell (cell shading not read)",
                        cnt,
                        PARTS[part].to_string(),
                    );
                } else {
                    cx.hidden.add(why, cnt, PARTS[part].to_string());
                }
            }
        };
    let mut units = chars.iter().enumerate().peekable();
    while let Some((cp, &(fc, u))) = units.next() {
        if cp % 4096 == 0 {
            cx.tick("doc:text")?;
        }
        let part = bounds.iter().position(|&b| (cp as u64) < b).unwrap_or(0);
        let ch = match u {
            0xD800..=0xDBFF => {
                let lo = units.peek().map_or(0, |(_, &(_, l))| l);
                if (0xDC00..0xE000).contains(&lo) {
                    units.next();
                    char::from_u32(
                        0x10000 + ((u32::from(u) - 0xD800) << 10) + (u32::from(lo) - 0xDC00),
                    )
                } else {
                    None
                }
                .unwrap_or('\u{FFFD}')
            }
            0x13 => {
                if fields.len() < 64 {
                    fields.push((String::new(), false));
                }
                continue;
            }
            0x14 | 0x15 => {
                // Separator: the instruction is complete, the result
                // follows; end: the field closes.
                let instr = match fields.last_mut() {
                    Some((instr, false)) => Some(std::mem::take(instr)),
                    _ => None,
                };
                if u == 0x14 {
                    if let Some(f) = fields.last_mut() {
                        f.1 = true;
                    }
                } else {
                    fields.pop();
                }
                if let Some(instr) = instr {
                    check_instruction(&instr, cx);
                    if !instr.trim().is_empty() {
                        let dst = match fields.iter_mut().rev().find(|f| !f.1) {
                            Some(f) => &mut f.0,
                            None => &mut parts[part],
                        };
                        dst.push_str(instr.trim());
                        dst.push(' ');
                    }
                }
                continue;
            }
            0x0B..=0x0E => {
                flush_seg(&mut seg, false, part, cx);
                '\n'
            }
            0x07 => {
                flush_seg(&mut seg, true, part, cx);
                '\t'
            }
            0x1E => '-',
            0x1F => continue,
            0xA0 => ' ',
            0..=0x1F => continue,
            _ => char::from_u32(u32::from(u)).unwrap_or('\u{FFFD}'),
        };
        if !ch.is_whitespace() {
            let p = props_at(&runs, fc);
            if p.deleted {
                deleted += 1;
            }
            let why = if p.vanish {
                Some("hidden text (vanish)")
            } else if p.tiny {
                Some("tiny text (< 2 pt)")
            } else if p.white {
                Some("white text")
            } else {
                None
            };
            if let Some(w) = why {
                match seg.iter_mut().find(|(x, _)| *x == w) {
                    Some(e) => e.1 += 1,
                    None => seg.push((w, 1)),
                }
            }
        }
        match fields.iter_mut().rev().find(|f| !f.1) {
            Some(f) => f.0.push(ch),
            None => parts[part].push(ch),
        }
    }
    flush_seg(&mut seg, false, 0, cx);
    for (f, _) in fields {
        check_instruction(&f, cx);
        parts[0].push_str(&f);
    }
    if deleted > 0 {
        cx.signal(
            "doc.tracked_deletions",
            Severity::Low,
            format!("{deleted} characters of deleted text kept in tracked changes (extracted)"),
        );
    }
    let mut sections: Vec<Section> = parts
        .into_iter()
        .enumerate()
        .map(|(k, text)| {
            Section::text(
                PARTS[k],
                text,
                TextSource::Embedded {
                    page: None,
                    part: format!("WordDocument {}", PARTS[k]),
                },
            )
        })
        .collect();
    let has_text = sections.iter().any(|s| !s.is_empty());
    if word95 {
        // PICF pictures of Word 6 / 95 (in the main stream) are not read.
        let pictures = chars.iter().filter(|&&(_, u)| u == 0x01).count();
        if pictures > 0 {
            if !has_text {
                return Err(refuse(
                    MIME,
                    "the document has no text and its Word 6 / 95 pictures cannot be read",
                ));
            }
            cx.image_skipped(
                "WordDocument",
                &format!("{pictures} Word 6 / 95 pictures are not read"),
            );
        }
        return Ok(Doc {
            label: "DOC (Word 6 / 95)".into(),
            mime: MIME,
            units: None,
            sections,
        });
    }
    // Comment authors (GrpXstAtnOwners, FibRgFcLcb97 pair 36): Xsts, a
    // 16-bit count and that many UTF-16 characters each.
    let (fc_own, lcb_own) = pair(36);
    if let Some(own) = table.get(fc_own..fc_own.saturating_add(lcb_own)) {
        let mut names: Vec<String> = Vec::new();
        let mut at = 0usize;
        while let Some(n) = u16_at(own, at) {
            cx.tick("doc:authors")?;
            let Some(s) = own.get(at + 2..at + 2 + 2 * usize::from(n)) else {
                break;
            };
            let name = utf16le(s).trim().to_string();
            if !name.is_empty() && !names.contains(&name) && cx.text_room() > name.len() {
                cx.use_text(name.len());
                names.push(name);
            }
            at += 2 + 2 * usize::from(n);
        }
        if !names.is_empty() {
            sections.push(Section::text(
                "comment authors",
                names.join("\n"),
                TextSource::Embedded {
                    page: None,
                    part: "GrpXstAtnOwners".into(),
                },
            ));
        }
    }
    // Shape descriptions (alternative text) in the drawing data
    // (DggInfo, FibRgFcLcb97 pair 50).
    let (fc_dgg, lcb_dgg) = pair(50);
    if let Some(dgg) = table.get(fc_dgg..fc_dgg.saturating_add(lcb_dgg)) {
        let list = shape_descriptions(dgg, "DggInfo", cx)?;
        sections.push(descriptions_section(&list, "DggInfo"));
    }
    let data = ole.read_opt("Data", cx)?.unwrap_or_default();
    let mut pictures = blips(&data, 64, cx)?;
    let more = 64usize.saturating_sub(pictures.len());
    pictures.extend(blips(&word, more, cx)?);
    ocr_pictures(&pictures, !has_text, cx, &mut sections)?;
    Ok(Doc {
        label: "DOC".into(),
        mime: MIME,
        units: None,
        sections,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sprms() {
        // vanish on, white colour, 1.5 pt.
        let g = [0x3C, 0x08, 0x01, 0x42, 0x2A, 0x08, 0x43, 0x4A, 0x03, 0x00];
        let p = chpx_props(&g);
        assert!(p.vanish && p.white && p.tiny);
        // White on a dark highlight is visible.
        let g = [0x42, 0x2A, 0x08, 0x0C, 0x2A, 0x01];
        assert!(!chpx_props(&g).white);
        // Variable-length operand is skipped correctly.
        let g = [
            0x71, 0xCA, 0x0A, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x3C, 0x08, 0x81,
        ];
        assert!(chpx_props(&g).vanish);
        // Bold (0x0835) is not hidden.
        let g = [0x35, 0x08, 0x01];
        assert!(!chpx_props(&g).vanish);
        let g = [0x3C, 0x08, 0x81];
        assert!(chpx_props(&g).vanish);
    }
}
