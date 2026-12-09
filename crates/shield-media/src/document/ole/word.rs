//! Word 97-2003 binary documents (MS-DOC).
//!
//! * FIB: Word 97 and later only (Word 6 / 95 are refused); encrypted
//!   (RC4 / CryptoAPI) and XOR-obfuscated documents are refused.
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
//!   are OCR'd.

use super::{blips, i32_at, local_path, ocr_pictures, refuse, u16_at, u32_at, Ole};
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

/// CHPX runs `(fc start, fc end, props)` from the PlcBteChpx.
fn chpx_runs(
    word: &[u8],
    plc: &[u8],
    cx: &mut Ctx<'_>,
) -> Result<Vec<(u32, u32, Props)>, MediaError> {
    let mut runs = Vec::new();
    if plc.len() < 8 {
        return Ok(runs);
    }
    let n = ((plc.len() - 4) / 8).min(65_536);
    for k in 0..n {
        cx.tick("doc:chpx")?;
        let Some(pn) = u32_at(plc, (n + 1) * 4 + k * 4) else {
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
                chpx_props(fkp.get(off + 1..(off + 1 + cb).min(511)).unwrap_or(&[]))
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

pub(super) fn extract(cx: &mut Ctx<'_>, ole: &mut Ole<'_>) -> Result<Doc, MediaError> {
    let word = ole.read("WordDocument", cx)?;
    let ident = u16_at(&word, 0).unwrap_or(0);
    let nfib = u16_at(&word, 2).unwrap_or(0);
    if ident != 0xA5EC && ident != 0xA5DC && ident != 0xA699 && ident != 0xA697 {
        return Err(bad("not a Word document (FIB identifier)"));
    }
    if ident != 0xA5EC || nfib < 0x00C1 {
        return Err(refuse(
            MIME,
            "Word 6.0 / 95 documents are not supported (Word 97 and later only)",
        ));
    }
    let flags = u16_at(&word, 0x0A).unwrap_or(0);
    if flags & 0x0100 != 0 {
        return Err(refuse(
            MIME,
            "password-protected (encrypted or obfuscated) Word documents cannot be inspected",
        ));
    }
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
    let blob = rglw + cslw * 4 + 2;
    let pair = |k: usize| -> (usize, usize) {
        (
            u32_at(&word, blob + k * 8).unwrap_or(0) as usize,
            u32_at(&word, blob + k * 8 + 4).unwrap_or(0) as usize,
        )
    };
    let (fc_clx, lcb_clx) = pair(33);
    let (fc_chpx, lcb_chpx) = pair(12);
    let clx = table
        .get(fc_clx..fc_clx.saturating_add(lcb_clx))
        .ok_or_else(|| bad("CLX outside the table stream"))?;
    // Skip Prc entries, find the Pcdt.
    let mut i = 0usize;
    let plc = loop {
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
        cx,
    )?;
    let total: u64 = ccp.iter().map(|&c| u64::from(c)).sum();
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
        if compressed {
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
