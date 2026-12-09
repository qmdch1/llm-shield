//! RTF: a bounded tokenizer that keeps the body text, footnotes, headers /
//! footers, comments, field instructions and results, `\v` hidden text,
//! and the `\info` metadata. Unicode comes from `\uN` (with `\ucN`
//! fallback skipping); `\'hh` and raw 8-bit bytes are decoded in the code
//! page of the current font (`\fcharset` in the font table: Hangul 949,
//! ShiftJIS 932, GB2312 936, Big5 950, Cyrillic 1251, ...) or else of the
//! document (`\ansicpg`, default 1252), double-byte pairs included;
//! unsupported code pages (Johab, Symbol) give U+FFFD
//! (`doc.unmapped_text`). Embedded OLE objects (`\object`, `\objdata`) are
//! reported as `doc.embedded_object` (High) — the classic RTF exploit
//! vector — PNG / JPEG / DIB pictures are OCR'd and EMF / WMF pictures
//! read structurally (`\pngblip`, `\jpegblip`, `\dibitmap`, `\emfblip`,
//! `\wmetafile`, hex or `\bin` data; `\nonshppict` fallbacks skipped).

use std::collections::HashMap;

use encoding_rs::Encoding;

use super::encoding::{for_codepage, is_lead_byte};
use super::ooxml::{check_field, luminance};
use super::{Ctx, Doc, Section};
use crate::{MediaError, Severity, TextSource};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dest {
    Body,
    Skip,
    ColorTbl,
    Info,
    FldInst,
    Pict,
    ObjData,
    /// Font table: `\fN` / `\fcharsetN` definitions, no text.
    FontTbl,
}

#[derive(Debug, Clone)]
struct State {
    dest: Dest,
    uc: u32,
    hidden: bool,
    fs: u32,
    cf: usize,
    highlight: usize,
    /// First control word of the group not seen yet.
    fresh: bool,
    ignorable: bool,
    info_field: Option<String>,
    pict_ok: bool,
    /// Current font (`\fN`), `None` = the default font (`\deffN`).
    font: Option<i64>,
}

/// Code page of 8-bit text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cp {
    W1252,
    Enc(&'static Encoding),
    Unsupported,
}

fn cp_of(codepage: i64) -> Cp {
    match for_codepage(codepage) {
        Some(e) if e == encoding_rs::WINDOWS_1252 => Cp::W1252,
        Some(e) if e != encoding_rs::UTF_8 => Cp::Enc(e),
        _ => Cp::Unsupported,
    }
}

/// `\fcharsetN` -> code page (`None`: use `\ansicpg`).
fn charset_cp(charset: i64) -> Option<i64> {
    Some(match charset {
        0..=2 => return None,
        77 => 10000,
        128 => 932,
        129 => 949,
        130 => 1361,
        134 => 936,
        136 => 950,
        161 => 1253,
        162 => 1254,
        163 => 1258,
        177 => 1255,
        178 => 1256,
        186 => 1257,
        204 => 1251,
        222 => 874,
        238 => 1250,
        _ => return None,
    })
}

/// 8-bit text decoding state: document code page, font charsets and a
/// pending lead byte of a double-byte character.
#[derive(Debug)]
struct CodePages {
    ansi: Cp,
    fonts: HashMap<i64, i64>,
    deff: i64,
    defining: Option<i64>,
    lead: Option<u8>,
}

impl CodePages {
    fn cp(&self, font: Option<i64>) -> Cp {
        let f = font.unwrap_or(self.deff);
        match self.fonts.get(&f).copied().and_then(charset_cp) {
            Some(cp) => cp_of(cp),
            None => self.ansi,
        }
    }

    /// Decodes byte `v` (>= 0x80) of font `font`: `None` while a lead byte
    /// waits for its trail byte, `Some(Err(()))` for an unmappable byte.
    fn byte(&mut self, font: Option<i64>, v: u8) -> Option<Result<String, ()>> {
        let enc = match self.cp(font) {
            Cp::W1252 => return Some(Ok(cp1252(v).to_string())),
            Cp::Unsupported => return Some(Err(())),
            Cp::Enc(e) => e,
        };
        let pair;
        let bytes: &[u8] = match self.lead.take() {
            Some(l) => {
                pair = [l, v];
                &pair
            }
            None if is_lead_byte(enc, v) => {
                self.lead = Some(v);
                return None;
            }
            None => {
                pair = [v, 0];
                &pair[..1]
            }
        };
        match enc.decode_without_bom_handling_and_without_replacement(bytes) {
            Some(t) => Some(Ok(t.into_owned())),
            None => Some(Err(())),
        }
    }
}

const CP1252_HIGH: [u16; 32] = [
    0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039,
    0x0152, 0xFFFD, 0x017D, 0xFFFD, 0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0xFFFD, 0x017E, 0x0178,
];

pub(crate) fn cp1252(b: u8) -> char {
    match b {
        0x80..=0x9F => {
            char::from_u32(u32::from(CP1252_HIGH[usize::from(b - 0x80)])).unwrap_or('\u{FFFD}')
        }
        _ => char::from(b),
    }
}

const SKIP_DESTS: &[&str] = &[
    "stylesheet",
    "listtable",
    "listoverridetable",
    "revtbl",
    "rsidtbl",
    "generator",
    "xmlnstbl",
    "mmathPr",
    "pgdsctbl",
    "filetbl",
    "themedata",
    "colorschememapping",
    "datastore",
    "latentstyles",
    "bkmkstart",
    "bkmkend",
    "fldtype",
    "nonshppict",
    "blipuid",
    "panose",
    "falt",
    "listtext",
    "pntext",
    "pntxta",
    "pntxtb",
    "protusertbl",
    "wgrffmtfilter",
    "xmlattrname",
    "xmlattrvalue",
    "passwordhash",
    "atnid",
    "atnauthor",
    "atndate",
    "atnref",
];

const INFO_FIELDS: &[&str] = &[
    "title",
    "subject",
    "author",
    "manager",
    "company",
    "operator",
    "category",
    "keywords",
    "comment",
    "doccomm",
    "hlinkbase",
];

pub(crate) fn extract(cx: &mut Ctx<'_>, b: &[u8]) -> Result<Doc, MediaError> {
    let max_depth = cx.cfg.max_nesting_depth as usize * 8;
    let mut st = State {
        dest: Dest::Body,
        uc: 1,
        hidden: false,
        fs: 24,
        cf: 0,
        highlight: 0,
        fresh: true,
        ignorable: false,
        info_field: None,
        pict_ok: false,
        font: None,
    };
    let mut stack: Vec<State> = Vec::new();
    let mut body = String::new();
    let mut meta = String::new();
    let mut instr = String::new();
    let mut colors: Vec<Option<(u8, u8, u8)>> = Vec::new();
    let mut cur_color: (Option<u8>, Option<u8>, Option<u8>) = (None, None, None);
    let mut cps = CodePages {
        ansi: Cp::W1252,
        fonts: HashMap::new(),
        deff: 0,
        defining: None,
        lead: None,
    };
    let mut skip = 0u32;
    let mut hex = String::new();
    let mut pictures: Vec<Vec<u8>> = Vec::new();
    let mut bin_pict: Vec<u8> = Vec::new();
    let mut other_pictures = 0usize;
    let mut i = 0usize;

    // Emits one decoded character into the current destination.
    fn emit(
        c: char,
        st: &State,
        body: &mut String,
        meta: &mut String,
        instr: &mut String,
        colors: &[Option<(u8, u8, u8)>],
        cx: &mut Ctx<'_>,
    ) {
        match st.dest {
            Dest::Body => {
                if !c.is_whitespace() {
                    let loc = "body".to_string();
                    let white = colors
                        .get(st.cf)
                        .copied()
                        .flatten()
                        .is_some_and(|col| luminance(col) > 0.9);
                    let lit = colors
                        .get(st.highlight)
                        .copied()
                        .flatten()
                        .is_some_and(|col| luminance(col) < 0.8);
                    if st.hidden {
                        cx.hidden.add("hidden text (\\v)", 1, loc);
                    } else if st.fs < 4 {
                        cx.hidden.add("tiny text (< 2 pt)", 1, loc);
                    } else if white && !lit {
                        cx.hidden.add("white text", 1, loc);
                    }
                }
                body.push(c);
            }
            Dest::Info => {
                if st.info_field.is_some() {
                    meta.push(c);
                }
            }
            Dest::FldInst => instr.push(c),
            _ => {}
        }
    }

    // Emits the outcome of [`CodePages::byte`].
    fn emit_bytes(
        out: Option<Result<String, ()>>,
        st: &State,
        body: &mut String,
        meta: &mut String,
        instr: &mut String,
        colors: &[Option<(u8, u8, u8)>],
        cx: &mut Ctx<'_>,
    ) {
        match out {
            None => {}
            Some(Ok(s)) => {
                for ch in s.chars() {
                    emit(ch, st, body, meta, instr, colors, cx);
                }
            }
            Some(Err(())) => {
                if st.dest == Dest::Body {
                    cx.unmapped += 1;
                }
                emit('\u{FFFD}', st, body, meta, instr, colors, cx);
            }
        }
    }

    while i < b.len() {
        cx.tick("document:rtf")?;
        let c = b[i];
        // A lead byte not followed by its trail byte (line breaks between
        // escapes are transparent).
        if cps.lead.is_some()
            && !(b[i..].starts_with(b"\\'") || c >= 0x80 || c == b'\r' || c == b'\n')
        {
            cps.lead = None;
            if st.dest == Dest::Body {
                cx.unmapped += 1;
            }
            emit(
                '\u{FFFD}', &st, &mut body, &mut meta, &mut instr, &colors, cx,
            );
        }
        match c {
            b'{' => {
                if stack.len() >= max_depth {
                    return Err(MediaError::too_large(
                        "rtf_depth",
                        max_depth as u64,
                        stack.len() as u64 + 1,
                    ));
                }
                stack.push(st.clone());
                st.fresh = true;
                st.ignorable = false;
                i += 1;
            }
            b'}' => {
                // Group end: finish destination-specific work.
                match st.dest {
                    Dest::FldInst if !stack.last().is_some_and(|p| p.dest == Dest::FldInst) => {
                        check_field(&instr, "rtf field", cx);
                        if !instr.trim().is_empty() {
                            body.push_str(instr.trim());
                            body.push(' ');
                        }
                        instr.clear();
                    }
                    Dest::Pict if !stack.last().is_some_and(|p| p.dest == Dest::Pict) => {
                        if st.pict_ok {
                            let bytes: Vec<u8> = if bin_pict.is_empty() {
                                hex.as_bytes()
                                    .as_chunks::<2>()
                                    .0
                                    .iter()
                                    .filter_map(|p| {
                                        u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok()
                                    })
                                    .collect()
                            } else {
                                std::mem::take(&mut bin_pict)
                            };
                            if pictures.len() < 64 {
                                pictures.push(bytes);
                            }
                        } else if !hex.is_empty() || !bin_pict.is_empty() {
                            other_pictures += 1;
                        }
                        hex.clear();
                        bin_pict.clear();
                    }
                    Dest::Info
                        if st.info_field.is_some()
                            && !stack.last().is_some_and(|p| p.info_field.is_some()) =>
                    {
                        meta.push('\n');
                    }
                    _ => {}
                }
                match stack.pop() {
                    Some(prev) => st = prev,
                    None => break,
                }
                i += 1;
            }
            b'\\' => {
                i += 1;
                let Some(&n) = b.get(i) else { break };
                if n.is_ascii_alphabetic() {
                    let ws = i;
                    while i < b.len() && b[i].is_ascii_alphabetic() && i - ws < 32 {
                        i += 1;
                    }
                    let word = std::str::from_utf8(&b[ws..i]).unwrap_or("");
                    let ps = i;
                    if i < b.len() && (b[i] == b'-' || b[i].is_ascii_digit()) {
                        i += 1;
                        while i < b.len() && b[i].is_ascii_digit() && i - ps < 11 {
                            i += 1;
                        }
                    }
                    let param: Option<i64> = std::str::from_utf8(&b[ps..i])
                        .ok()
                        .and_then(|p| p.parse().ok());
                    if i < b.len() && b[i] == b' ' {
                        i += 1;
                    }
                    let first = st.fresh;
                    st.fresh = false;
                    if skip > 0 {
                        skip -= 1;
                        continue;
                    }
                    // Destinations.
                    if first || st.ignorable {
                        if SKIP_DESTS.contains(&word) {
                            st.dest = Dest::Skip;
                            continue;
                        }
                        match word {
                            "colortbl" => {
                                st.dest = Dest::ColorTbl;
                                continue;
                            }
                            "fonttbl" => {
                                st.dest = Dest::FontTbl;
                                continue;
                            }
                            "info" => {
                                st.dest = Dest::Info;
                                continue;
                            }
                            w if st.dest == Dest::Info && INFO_FIELDS.contains(&w) => {
                                st.info_field = Some(w.to_string());
                                meta.push_str(w);
                                meta.push_str(": ");
                                continue;
                            }
                            "fldinst" => {
                                st.dest = Dest::FldInst;
                                continue;
                            }
                            "pict" => {
                                st.dest = Dest::Pict;
                                st.pict_ok = false;
                                continue;
                            }
                            "object" => {
                                cx.signal(
                                    "doc.embedded_object",
                                    Severity::High,
                                    "embedded OLE object in RTF (\\object)",
                                );
                                continue;
                            }
                            "objdata" | "objclass" | "objname" => {
                                if word == "objdata" {
                                    cx.signal(
                                        "doc.embedded_object",
                                        Severity::High,
                                        "OLE object data in RTF (\\objdata)",
                                    );
                                }
                                st.dest = Dest::ObjData;
                                continue;
                            }
                            _ => {
                                if st.ignorable && st.dest != Dest::Skip {
                                    // Unknown ignorable destination: readers
                                    // skip it, so no one sees its text.
                                    let known_text = matches!(
                                        word,
                                        "footnote"
                                            | "annotation"
                                            | "shppict"
                                            | "userprops"
                                            | "fldrslt"
                                    );
                                    if !known_text {
                                        st.dest = Dest::Skip;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                    match word {
                        "objautlink" | "objupdate" | "objlink" => cx.signal(
                            "doc.embedded_object",
                            Severity::High,
                            format!("auto-updating linked object in RTF (\\{word})"),
                        ),
                        // PNG / JPEG, EMF, WMF and DIB pictures are read
                        // (document/picture.rs); PICT, OS/2 metafiles and
                        // device-dependent bitmaps are not.
                        "pngblip" | "jpegblip" | "emfblip" | "wmetafile" | "dibitmap"
                            if st.dest == Dest::Pict =>
                        {
                            st.pict_ok = true
                        }
                        "bin" => {
                            let n = usize::try_from(param.unwrap_or(0).max(0)).unwrap_or(0);
                            let end = i.saturating_add(n).min(b.len());
                            if st.dest == Dest::Pict && bin_pict.len() + (end - i) <= 64 << 20 {
                                bin_pict.extend_from_slice(&b[i..end]);
                            }
                            i = end;
                        }
                        "ansicpg" => cps.ansi = cp_of(param.unwrap_or(1252)),
                        "deff" => cps.deff = param.unwrap_or(0),
                        "f" if st.dest == Dest::FontTbl => cps.defining = param,
                        "f" => st.font = param,
                        "fcharset" if st.dest == Dest::FontTbl => {
                            if let (Some(f), Some(cs)) = (cps.defining, param) {
                                if cps.fonts.len() < 4096 {
                                    cps.fonts.insert(f, cs);
                                }
                            }
                        }
                        "uc" => st.uc = u32::try_from(param.unwrap_or(1).clamp(0, 16)).unwrap_or(1),
                        "u" => {
                            let v = param.unwrap_or(0);
                            let v = if v < 0 { v + 65_536 } else { v };
                            let ch = char::from_u32(u32::try_from(v).unwrap_or(0xFFFD))
                                .unwrap_or('\u{FFFD}');
                            emit(ch, &st, &mut body, &mut meta, &mut instr, &colors, cx);
                            skip = st.uc;
                        }
                        "par" | "line" | "sect" | "page" | "row" => {
                            emit('\n', &st, &mut body, &mut meta, &mut instr, &colors, cx)
                        }
                        "tab" | "cell" => {
                            emit('\t', &st, &mut body, &mut meta, &mut instr, &colors, cx)
                        }
                        "v" => st.hidden = param != Some(0),
                        "fs" => st.fs = u32::try_from(param.unwrap_or(24).max(0)).unwrap_or(24),
                        "cf" => st.cf = usize::try_from(param.unwrap_or(0).max(0)).unwrap_or(0),
                        "highlight" | "cb" | "chcbpat" => {
                            st.highlight = usize::try_from(param.unwrap_or(0).max(0)).unwrap_or(0)
                        }
                        "plain" => {
                            st.hidden = false;
                            st.fs = 24;
                            st.cf = 0;
                            st.highlight = 0;
                        }
                        "red" | "green" | "blue" if st.dest == Dest::ColorTbl => {
                            let v = u8::try_from(param.unwrap_or(0).clamp(0, 255)).unwrap_or(0);
                            match word {
                                "red" => cur_color.0 = Some(v),
                                "green" => cur_color.1 = Some(v),
                                _ => cur_color.2 = Some(v),
                            }
                        }
                        "emdash" => emit('—', &st, &mut body, &mut meta, &mut instr, &colors, cx),
                        "endash" => emit('–', &st, &mut body, &mut meta, &mut instr, &colors, cx),
                        "bullet" => emit('•', &st, &mut body, &mut meta, &mut instr, &colors, cx),
                        "lquote" => emit('‘', &st, &mut body, &mut meta, &mut instr, &colors, cx),
                        "rquote" => emit('’', &st, &mut body, &mut meta, &mut instr, &colors, cx),
                        "ldblquote" => {
                            emit('“', &st, &mut body, &mut meta, &mut instr, &colors, cx)
                        }
                        "rdblquote" => {
                            emit('”', &st, &mut body, &mut meta, &mut instr, &colors, cx)
                        }
                        _ => {}
                    }
                    continue;
                }
                // Control symbols.
                i += 1;
                st.fresh = false;
                match n {
                    b'*' => {
                        st.ignorable = true;
                        st.fresh = true;
                    }
                    b'\'' => {
                        let h = b.get(i..i + 2).and_then(|h| std::str::from_utf8(h).ok());
                        let v = h.and_then(|h| u8::from_str_radix(h, 16).ok());
                        i += 2;
                        if skip > 0 {
                            skip -= 1;
                            continue;
                        }
                        if let Some(v) = v {
                            let out = if v < 0x80 {
                                Some(Ok(cp1252(v).to_string()))
                            } else {
                                cps.byte(st.font, v)
                            };
                            emit_bytes(out, &st, &mut body, &mut meta, &mut instr, &colors, cx);
                        }
                    }
                    b'\\' | b'{' | b'}' => {
                        if skip > 0 {
                            skip -= 1;
                            continue;
                        }
                        emit(
                            char::from(n),
                            &st,
                            &mut body,
                            &mut meta,
                            &mut instr,
                            &colors,
                            cx,
                        );
                    }
                    b'~' => emit(' ', &st, &mut body, &mut meta, &mut instr, &colors, cx),
                    b'_' => emit('-', &st, &mut body, &mut meta, &mut instr, &colors, cx),
                    b'\n' | b'\r' => emit('\n', &st, &mut body, &mut meta, &mut instr, &colors, cx),
                    _ => {}
                }
            }
            b'\r' | b'\n' => i += 1,
            _ => {
                i += 1;
                st.fresh = false;
                if skip > 0 {
                    skip -= 1;
                    continue;
                }
                match st.dest {
                    Dest::ColorTbl => {
                        if c == b';' {
                            colors.push(match cur_color {
                                (Some(r), Some(g), Some(bl)) => Some((r, g, bl)),
                                _ => None,
                            });
                            cur_color = (None, None, None);
                        }
                    }
                    Dest::Pict | Dest::ObjData => {
                        if st.dest == Dest::Pict
                            && c.is_ascii_hexdigit()
                            && hex.len() < 64 * 1024 * 1024
                        {
                            hex.push(char::from(c));
                        }
                    }
                    Dest::FontTbl => {}
                    _ => {
                        let out = if c < 0x80 {
                            Some(Ok(cp1252(c).to_string()))
                        } else {
                            cps.byte(st.font, c)
                        };
                        emit_bytes(out, &st, &mut body, &mut meta, &mut instr, &colors, cx);
                    }
                }
            }
        }
    }
    let mut sections = vec![Section::text(
        "body",
        body.clone(),
        TextSource::Embedded {
            page: None,
            part: "rtf".into(),
        },
    )];
    if !meta.trim().is_empty() {
        let mut s = Section::new("metadata");
        s.push(
            meta,
            TextSource::Metadata {
                container: "rtf-info",
                field: "info".into(),
            },
        );
        sections.push(s);
    }
    let has_text = !body.trim().is_empty();
    if other_pictures > 0 {
        if !has_text && pictures.is_empty() {
            return Err(MediaError::UnsupportedFormat {
                kind: crate::MediaKind::Document,
                detected: Some("application/rtf"),
                reason:
                    "the document has no text and its pictures (PICT / OS/2 metafile / device-dependent bitmap) cannot be read"
                        .into(),
            });
        }
        cx.image_skipped(
            "rtf pictures",
            &format!(
                "{other_pictures} PICT / OS/2 metafile / device-dependent bitmap pictures are not read"
            ),
        );
    }
    // 8-bit text of WMF / EMF pictures without a font character set.
    if let Cp::Enc(e) = cps.ansi {
        cx.codepage = Some(e);
    }
    let mut read_any = false;
    for (n, p) in pictures.iter().enumerate() {
        let location = format!("picture {}", n + 1);
        read_any |=
            super::picture::inspect(cx, p, &location, !has_text && !read_any, &mut sections)?;
    }
    Ok(Doc {
        label: "RTF".into(),
        mime: "application/rtf",
        units: None,
        sections,
    })
}
