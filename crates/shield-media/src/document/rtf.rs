//! RTF: a bounded tokenizer that keeps the body text, footnotes, headers /
//! footers, comments, field instructions and results, `\v` hidden text,
//! and the `\info` metadata. Unicode comes from `\uN` (with `\ucN`
//! fallback skipping); `\'hh` is decoded for code page 1252, other code
//! pages give U+FFFD. Embedded OLE objects (`\object`, `\objdata`) are
//! reported as `doc.embedded_object` (High) — the classic RTF exploit
//! vector — and PNG / JPEG pictures are OCR'd.

use super::ooxml::{check_field, luminance};
use super::{Ctx, Doc, ImageOutcome, Section};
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
    "fonttbl",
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
    };
    let mut stack: Vec<State> = Vec::new();
    let mut body = String::new();
    let mut meta = String::new();
    let mut instr = String::new();
    let mut colors: Vec<Option<(u8, u8, u8)>> = Vec::new();
    let mut cur_color: (Option<u8>, Option<u8>, Option<u8>) = (None, None, None);
    let mut ansi_1252 = true;
    let mut skip = 0u32;
    let mut hex = String::new();
    let mut pictures: Vec<Vec<u8>> = Vec::new();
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

    while i < b.len() {
        cx.tick("document:rtf")?;
        let c = b[i];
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
                            let bytes: Vec<u8> = hex
                                .as_bytes()
                                .as_chunks::<2>()
                                .0
                                .iter()
                                .filter_map(|p| {
                                    u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok()
                                })
                                .collect();
                            if pictures.len() < 64 {
                                pictures.push(bytes);
                            }
                        } else if !hex.is_empty() {
                            other_pictures += 1;
                        }
                        hex.clear();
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
                        "pngblip" | "jpegblip" if st.dest == Dest::Pict => st.pict_ok = true,
                        "bin" => {
                            let n = usize::try_from(param.unwrap_or(0).max(0)).unwrap_or(0);
                            i = i.saturating_add(n).min(b.len());
                        }
                        "ansicpg" => ansi_1252 = param == Some(1252),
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
                            let ch = if v < 0x80 || ansi_1252 {
                                cp1252(v)
                            } else {
                                if matches!(st.dest, Dest::Body) {
                                    cx.unmapped += 1;
                                }
                                '\u{FFFD}'
                            };
                            emit(ch, &st, &mut body, &mut meta, &mut instr, &colors, cx);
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
                    _ => {
                        let ch = if c < 0x80 || ansi_1252 {
                            cp1252(c)
                        } else {
                            if st.dest == Dest::Body {
                                cx.unmapped += 1;
                            }
                            '\u{FFFD}'
                        };
                        emit(ch, &st, &mut body, &mut meta, &mut instr, &colors, cx);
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
                    "the document has no text and its pictures (metafile / bitmap) cannot be OCR'd"
                        .into(),
            });
        }
        cx.image_skipped(
            "rtf pictures",
            &format!("{other_pictures} metafile / bitmap pictures are not OCR'd"),
        );
    }
    for (n, p) in pictures.iter().enumerate() {
        let location = format!("picture {}", n + 1);
        if crate::sniff::image_type(p).is_none() {
            if !has_text {
                return Err(MediaError::decode(
                    crate::MediaKind::Document,
                    "RTF picture data is not a valid PNG / JPEG",
                ));
            }
            cx.image_skipped(&location, "invalid picture data");
            continue;
        }
        match cx.ocr_image(p, None, &location, !has_text)? {
            ImageOutcome::Read(r) => {
                super::ooxml::push_ocr_sections(&mut sections, &location, &r, "")
            }
            ImageOutcome::Skipped(why) => cx.image_skipped(&location, &why),
        }
    }
    Ok(Doc {
        label: "RTF".into(),
        mime: "application/rtf",
        units: None,
        sections,
    })
}
