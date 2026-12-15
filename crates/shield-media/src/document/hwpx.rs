//! HWPX (OWPML, KS X 6101): a ZIP package (`mimetype` =
//! `application/hwp+zip`) of XML parts.
//!
//! * Text: every `Contents/section*.xml` (body, tables, text boxes,
//!   headers / footers, foot- / endnotes, memos, hidden comments, form
//!   objects, equations, text art, shape descriptions), master pages and
//!   the other content parts (charts, custom XML); `Contents/content.hpf`
//!   metadata; `Preview/PrvText.txt` is inspected, not forwarded.
//! * Hidden text: runs whose character property (`hh:charPr` in
//!   `Contents/header.xml`) is smaller than 2 pt, squeezed below 10 %
//!   width or white without shading are `doc.hidden_text`; hidden comments
//!   (`hp:hiddenComment`, 숨은 설명) `doc.hidden_content`; deleted text of
//!   tracked changes `doc.tracked_deletions`.
//! * Structure: scripts with code (`Scripts/*` beyond Hancom's empty
//!   template) are `doc.script` (High); OLE objects and executables in the
//!   package `doc.embedded_object` (High, shared package checks); linked
//!   OLE objects, hyperlinks to local / network paths and external
//!   manifest items `doc.external_reference`; encrypted packages are
//!   refused.
//! * `BinData` pictures are OCR'd, recognised by their content whatever
//!   their name; BinData that is not a readable picture (and not an OLE
//!   object, executable or archive, reported as such) is
//!   `doc.image_not_inspected`.

use std::collections::{HashMap, HashSet};

use super::ole::local_path;
use super::ooxml::{check_entries, luminance};
use super::sniff::HWPX_MIME;
use super::xml::{self, AllText, Handler, Ns, Start};
use super::zip::{short, Archive};
use super::{picture, Ctx, Doc, Section};
use crate::{MediaError, MediaKind, Severity, TextSource};

/// BinData names read as pictures by their extension (the content still
/// decides how: [`picture::inspect`]).
const PICTURE_EXTENSIONS: [&str; 11] = [
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".dib", ".tif", ".tiff", ".wmf", ".emf",
];

/// Whether a BinData entry starting with `head` is an OLE object (bare or
/// behind HWPX's 4-byte length), an executable or an archive: those are
/// reported by `check_entries`.
fn is_container(head: &[u8]) -> bool {
    let ole = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";
    head.starts_with(ole)
        || head.get(4..12) == Some(&ole[..])
        || head.starts_with(b"MZ")
        || head.starts_with(b"\x7FELF")
        || [
            &b"PK\x03\x04"[..],
            b"7z\xBC\xAF\x27\x1C",
            b"Rar!\x1A\x07",
            b"\x1F\x8B",
            b"BZh",
            b"\xFD7zXZ\x00",
            b"MSCF",
        ]
        .iter()
        .any(|m| head.starts_with(m))
}

fn rgb(v: &str) -> Option<Rgb> {
    let v = v.trim().trim_start_matches('#');
    // Byte slicing below: only ASCII (a value from the file may hold
    // multi-byte characters).
    if v.len() != 6 || !v.is_ascii() {
        return None;
    }
    let p = |i: usize| u8::from_str_radix(&v[i..i + 2], 16).ok();
    Some((p(0)?, p(2)?, p(4)?))
}

type Rgb = (u8, u8, u8);

/// An `hh:charPr` being read.
struct CharPr {
    id: String,
    height: i64,
    color: Option<Rgb>,
    shade: Option<Rgb>,
    ratio: i64,
    rel: i64,
}

/// `hh:charPr` id -> hiding technique, and `hh:borderFill` id -> fill
/// colour (from `Contents/header.xml`).
#[derive(Default)]
struct CharPrScan {
    out: HashMap<String, &'static str>,
    /// White character properties (decided against the background later).
    white: HashMap<String, Option<String>>,
    fills: HashMap<String, Rgb>,
    cur: Option<CharPr>,
    cur_fill_ref: Option<String>,
    border_fill: Option<String>,
}

fn min_slot(e: &Start<'_>) -> i64 {
    ["hangul", "latin"]
        .iter()
        .filter_map(|k| e.attr(k)?.parse::<i64>().ok())
        .min()
        .unwrap_or(100)
}

impl Handler for CharPrScan {
    fn start(&mut self, e: &Start<'_>, _cx: &mut Ctx<'_>) {
        if e.ns != Ns::Hwp {
            return;
        }
        match e.local {
            "borderFill" => self.border_fill = e.attr("id").map(str::to_string),
            "winBrush" => {
                if let (Some(id), Some(c)) = (&self.border_fill, e.attr("faceColor").and_then(rgb))
                {
                    if self.fills.len() < 65_536 {
                        self.fills.insert(id.clone(), c);
                    }
                }
            }
            "charPr" => {
                self.cur_fill_ref = e.attr("borderFillIDRef").map(str::to_string);
                self.cur = Some(CharPr {
                    id: e.attr("id").unwrap_or("").to_string(),
                    height: e
                        .attr("height")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(1000),
                    color: e.attr("textColor").and_then(rgb),
                    shade: e.attr("shadeColor").and_then(rgb),
                    ratio: 100,
                    rel: 100,
                });
            }
            "ratio" => {
                if let Some(c) = self.cur.as_mut() {
                    c.ratio = min_slot(e);
                }
            }
            "relSz" => {
                if let Some(c) = self.cur.as_mut() {
                    c.rel = min_slot(e);
                }
            }
            _ => {}
        }
    }

    fn end(&mut self, ns: Ns, local: &str, _cx: &mut Ctx<'_>) {
        if ns == Ns::Hwp && local == "borderFill" {
            self.border_fill = None;
        }
        if ns != Ns::Hwp || local != "charPr" {
            return;
        }
        let Some(CharPr {
            id,
            height,
            color,
            shade,
            ratio,
            rel,
        }) = self.cur.take()
        else {
            return;
        };
        let white =
            color.is_some_and(|c| luminance(c) > 0.9) && shade.is_none_or(|s| luminance(s) > 0.8);
        let why = if height * rel / 100 < 200 {
            Some("tiny text (< 2 pt)")
        } else if ratio < 10 {
            Some("text squeezed below 10 % width")
        } else {
            None
        };
        if self.out.len() >= 65_536 {
            return;
        }
        if let Some(w) = why {
            self.out.insert(id, w);
        } else if white {
            self.white.insert(id, self.cur_fill_ref.take());
        }
    }

    fn text(&mut self, _: &str, _: &mut Ctx<'_>) {}
}

/// Text of a section / master page part.
struct SectionText<'a> {
    part: String,
    char_prs: &'a HashMap<String, &'static str>,
    /// White character properties -> their own text fill reference.
    white: &'a HashMap<String, Option<String>>,
    fills: &'a HashMap<String, Rgb>,
    /// The part draws pictures (text may sit on them).
    has_pictures: bool,
    /// (depth, fill colour or None) of cells, tables and shapes.
    backgrounds: Vec<(usize, Option<Rgb>)>,
    /// White run open: (depth, its text fill).
    white_run: Option<(usize, Option<Rgb>)>,
    out: String,
    /// Field parameters and other machine text (inspected only).
    params: String,
    depth: usize,
    /// (depth, hidden technique of the run).
    runs: Vec<(usize, Option<&'static str>)>,
    hidden_comment: Option<usize>,
    in_params: Option<usize>,
    param_name: Option<String>,
    field_types: Vec<(usize, String)>,
    deleting: bool,
    deleted: usize,
    cells: usize,
    /// Text (`out` and `params`) is kept up to this length (the document's
    /// collected-text budget); past it runs are still classified.
    max_out: usize,
}

impl SectionText<'_> {
    fn location(&self) -> String {
        short(&self.part)
    }

    fn room(&self) -> bool {
        self.out.len() + self.params.len() < self.max_out
    }
}

impl Handler for SectionText<'_> {
    fn start(&mut self, e: &Start<'_>, cx: &mut Ctx<'_>) {
        self.depth += 1;
        let d = self.depth;
        if e.ns != Ns::Hwp {
            return;
        }
        match e.local {
            "run" => {
                let id = e.attr("charPrIDRef").unwrap_or("");
                let why = self.char_prs.get(id).copied();
                self.runs.push((d, why));
                if let Some(fill_ref) = self.white.get(id) {
                    let fill = fill_ref.as_ref().and_then(|f| self.fills.get(f).copied());
                    self.white_run = Some((d, fill));
                }
            }
            "tc" | "tbl" => {
                let fill = e
                    .attr("borderFillIDRef")
                    .and_then(|f| self.fills.get(f).copied());
                self.backgrounds.push((d, fill));
                if e.local == "tc" {
                    self.cells += 1;
                }
            }
            "rect" | "ellipse" | "polygon" | "arc" | "curve" | "container" | "pic" | "textart"
            | "connectLine" | "line" => {
                self.backgrounds.push((d, None));
                if e.local == "textart" && self.room() {
                    if let Some(t) = e.attr("text") {
                        self.out.push_str(t);
                        self.out.push('\n');
                    }
                }
            }
            "winBrush" => {
                // Fill of the innermost shape.
                if let (Some(top), Some(c)) = (
                    self.backgrounds.last_mut(),
                    e.attr("faceColor").and_then(rgb),
                ) {
                    top.1 = Some(c);
                }
            }
            "tab" => self.out.push('\t'),
            "lineBreak" => self.out.push('\n'),
            "nbSpace" | "fwSpace" => self.out.push(' '),
            "hyphen" => self.out.push('-'),
            "deleteBegin" => self.deleting = true,
            "deleteEnd" => self.deleting = false,
            "hiddenComment" => {
                if self.hidden_comment.is_none() {
                    self.hidden_comment = Some(d);
                    self.out.push_str("\n[hidden comment] ");
                }
            }
            "fieldBegin" => {
                let t = e.attr("type").unwrap_or("").to_string();
                if t == "MEMO" {
                    self.out.push_str("\n[memo] ");
                }
                self.field_types.push((d, t));
            }
            "parameters" => self.in_params = self.in_params.or(Some(d)),
            "stringParam" => self.param_name = e.attr("name").map(str::to_string),

            "listItem" if self.room() => {
                if let Some(t) = e.attr("displayText") {
                    self.out.push_str(t);
                    self.out.push('\n');
                }
            }
            "btn" | "checkBtn" | "radioBtn" if self.room() => {
                if let Some(t) = e.attr("caption") {
                    self.out.push_str(t);
                    self.out.push('\n');
                }
            }
            "ole" if e.attr("objectType") == Some("LINK") => {
                let target = e.attr("href").unwrap_or("");
                cx.signal(
                    "doc.external_reference",
                    Severity::High,
                    format!("linked OLE object {} ({})", short(target), self.location()),
                );
            }
            _ => {}
        }
    }

    fn end(&mut self, ns: Ns, local: &str, _cx: &mut Ctx<'_>) {
        if ns == Ns::Hwp {
            match local {
                "p" => {
                    if self.cells > 0 {
                        if !self.out.ends_with([' ', '\t', '\n']) {
                            self.out.push(' ');
                        }
                    } else {
                        self.out.push('\n');
                    }
                }
                "tc" => {
                    self.cells = self.cells.saturating_sub(1);
                    while self.out.ends_with(' ') {
                        self.out.pop();
                    }
                    self.out.push('\t');
                }
                "tr" | "tbl" => {
                    while self.out.ends_with('\t') {
                        self.out.pop();
                    }
                    self.out.push('\n');
                }
                "stringParam" => self.param_name = None,
                _ => {}
            }
        }
        let d = self.depth;
        self.runs.retain(|(rd, _)| *rd < d);
        self.backgrounds.retain(|(bd, _)| *bd < d);
        if self.white_run.is_some_and(|(wd, _)| wd >= d) {
            self.white_run = None;
        }
        self.field_types.retain(|(fd, _)| *fd < d);
        if self.hidden_comment == Some(d) {
            self.hidden_comment = None;
            self.out.push('\n');
        }
        if self.in_params == Some(d) {
            self.in_params = None;
        }
        self.depth = self.depth.saturating_sub(1);
    }

    fn text(&mut self, t: &str, cx: &mut Ctx<'_>) {
        if t.trim().is_empty() && self.runs.is_empty() {
            return;
        }
        if self.in_params.is_some() {
            let field = self.field_types.last().map_or("", |(_, f)| f.as_str());
            let name = self.param_name.as_deref().unwrap_or("");
            if field == "HYPERLINK" && matches!(name, "Command" | "Path") {
                let target = super::ole::hwp_command_target(t);
                let raw = t.split(';').next().unwrap_or("");
                if local_path(&target) || local_path(raw) {
                    cx.signal(
                        "doc.external_reference",
                        Severity::High,
                        format!(
                            "hyperlink to a local / network path {} ({})",
                            short(&target),
                            self.location()
                        ),
                    );
                }
            }
            if self.room() {
                self.params.push_str(t.trim());
                self.params.push('\n');
            }
            return;
        }
        let n = t.chars().filter(|c| !c.is_whitespace()).count();
        if let Some(why) = self.runs.last().and_then(|r| r.1) {
            cx.hidden.add(why, n, self.location());
        } else if let Some((_, own_fill)) = self.white_run {
            // White text is visible on a dark text, cell, table or shape
            // fill; with no fill but pictures in the part it may sit on a
            // picture (Medium, like PDF text over an unverified image).
            let bg = own_fill.or_else(|| self.backgrounds.iter().rev().find_map(|b| b.1));
            match bg {
                Some(c) if luminance(c) < 0.8 => {}
                Some(_) => cx.hidden.add("white text", n, self.location()),
                None if self.has_pictures || !self.backgrounds.is_empty() => cx.hidden_content.add(
                    "white text with an unknown background (over a picture or shape?)",
                    n,
                    self.location(),
                ),
                None => cx.hidden.add("white text", n, self.location()),
            }
        }
        if self.hidden_comment.is_some() {
            cx.hidden_content
                .add("hidden comment (숨은 설명)", n, self.location());
        }
        if self.deleting {
            self.deleted += n;
        }
        if self.room() {
            self.out.push_str(t);
        }
    }

    fn comment(&mut self, t: &str, cx: &mut Ctx<'_>) {
        if t.trim().is_empty() {
            return;
        }
        let n = t.chars().filter(|c| !c.is_whitespace()).count();
        cx.hidden_content.add("XML comment", n, self.location());
        if !self.room() {
            return;
        }
        self.out.push('\n');
        self.out.push_str(t.trim());
        self.out.push('\n');
    }
}

/// `content.hpf`: metadata text and manifest items with external targets.
#[derive(Default)]
struct Package {
    meta: String,
    meta_name: Option<String>,
}

impl Handler for Package {
    fn start(&mut self, e: &Start<'_>, cx: &mut Ctx<'_>) {
        self.meta_name = Some(e.attr("name").unwrap_or(e.local).to_string());
        if e.local == "item" {
            let href = e.attr("href").unwrap_or("");
            let external = href.contains("://")
                || local_path(href)
                || href.starts_with("..")
                || href.starts_with('/');
            if external && !href.is_empty() {
                let sev = if local_path(href) || href.starts_with("..") {
                    Severity::High
                } else {
                    Severity::Medium
                };
                cx.signal(
                    "doc.external_reference",
                    sev,
                    format!("external package item {}", short(href)),
                );
            }
        }
    }
    fn end(&mut self, _: Ns, _: &str, _: &mut Ctx<'_>) {
        self.meta_name = None;
    }
    fn text(&mut self, t: &str, _: &mut Ctx<'_>) {
        let t = t.trim();
        if t.is_empty() {
            return;
        }
        let name = self.meta_name.as_deref().unwrap_or("meta");
        self.meta.push_str(&format!("{name}: {t}\n"));
    }
}

/// Script text: UTF-16LE (what Hancom writes) or UTF-8.
fn script_text(b: &[u8]) -> String {
    let b16 = b.strip_prefix(b"\xFF\xFE").unwrap_or(b);
    let zeros = b16.iter().skip(1).step_by(2).filter(|&&c| c == 0).count();
    if b16.len() >= 2 && zeros * 2 >= b16.len() / 2 {
        super::ole::utf16le(b16)
    } else {
        String::from_utf8_lossy(b.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(b)).into_owned()
    }
}

fn number(name: &str) -> u32 {
    name.chars()
        .filter(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .unwrap_or(u32::MAX)
}

pub(crate) fn extract(cx: &mut Ctx<'_>, archive: &Archive<'_>) -> Result<Doc, MediaError> {
    // Encrypted packages carry encryption data in the manifest.
    let encrypted = match archive.find("META-INF/manifest.xml") {
        Some(i) => String::from_utf8_lossy(&archive.read(i, cx)?)
            .to_ascii_lowercase()
            .contains("encryption-data"),
        None => false,
    } || archive.find("META-INF/encryption.xml").is_some();
    if encrypted {
        return Err(MediaError::UnsupportedFormat {
            kind: MediaKind::Document,
            detected: Some(HWPX_MIME),
            reason: "encrypted (password-protected) HWPX documents cannot be inspected".into(),
        });
    }
    check_entries(archive, cx)?;
    for (i, e) in archive.entries.iter().enumerate() {
        let l = e.name.to_ascii_lowercase();
        if l.starts_with("scripts/") && !e.is_dir() {
            let src = script_text(&archive.read(i, cx)?);
            if super::ole::script_has_code(&src) {
                cx.signal(
                    "doc.script",
                    Severity::High,
                    format!("HWPX script with code in {}", short(&e.name)),
                );
            }
        }
    }
    let mut scan = CharPrScan::default();
    if let Some(i) = archive.find("Contents/header.xml") {
        let data = archive.read(i, cx)?;
        xml::walk(&data, "Contents/header.xml", true, cx, &mut scan)?;
    }
    let mut meta = String::new();
    if let Some(i) = archive.find("Contents/content.hpf") {
        let data = archive.read(i, cx)?;
        let mut h = Package::default();
        xml::walk(&data, "Contents/content.hpf", true, cx, &mut h)?;
        meta = h.meta;
    }
    // Content parts: sections, then master pages, then the rest.
    let mut parts: Vec<(u32, u32, usize, String)> = archive
        .entries
        .iter()
        .enumerate()
        .filter(|(_, e)| !e.is_dir() && e.name.to_ascii_lowercase().ends_with(".xml"))
        .filter_map(|(i, e)| {
            let l = e.name.to_ascii_lowercase();
            let rank = if l.starts_with("contents/section") {
                0
            } else if l.starts_with("contents/masterpage") {
                1
            } else if l == "contents/header.xml"
                || l.starts_with("meta-inf/")
                || l == "version.xml"
                || l == "settings.xml"
            {
                return None;
            } else {
                2
            };
            Some((rank, number(&l), i, e.name.clone()))
        })
        .collect();
    parts.sort();
    let section_count = parts.iter().filter(|p| p.0 == 0).count();
    if section_count == 0 {
        return Err(MediaError::decode(
            MediaKind::Document,
            "HWPX package without Contents/section*.xml",
        ));
    }
    if section_count > cx.cfg.max_pages as usize {
        return Err(MediaError::too_large(
            "pages",
            u64::from(cx.cfg.max_pages),
            section_count as u64,
        ));
    }
    let mut sections = Vec::new();
    let mut params = String::new();
    let mut deleted = 0usize;
    for (rank, _, i, name) in parts {
        cx.deadline.check("document:parts")?;
        let data = archive.read(i, cx)?;
        let has_pictures = memchr::memmem::find(&data, b"<hp:pic ").is_some();
        let mut h = SectionText {
            part: name.clone(),
            char_prs: &scan.out,
            white: &scan.white,
            fills: &scan.fills,
            has_pictures,
            backgrounds: Vec::new(),
            white_run: None,
            out: String::new(),
            params: String::new(),
            depth: 0,
            runs: Vec::new(),
            hidden_comment: None,
            in_params: None,
            param_name: None,
            field_types: Vec::new(),
            deleting: false,
            deleted: 0,
            cells: 0,
            max_out: cx.text_room(),
        };
        let out = if rank < 2 {
            xml::walk(&data, &name, true, cx, &mut h)?;
            cx.use_text(h.out.len() + h.params.len());
            params.push_str(&h.params);
            deleted += h.deleted;
            h.out
        } else {
            let mut a = AllText::default();
            a.limit = Some(cx.text_room());
            xml::walk(&data, &name, true, cx, &mut a)?;
            cx.use_text(a.out.len() + a.comments.len());
            format!("{}{}", a.out, a.comments)
        };
        let title = match rank {
            0 => format!("section {}", number(&name)),
            1 => format!("master page {}", number(&name)),
            _ => short(&name),
        };
        sections.push(Section::text(
            title,
            out,
            TextSource::Embedded {
                page: None,
                part: name,
            },
        ));
    }
    if deleted > 0 {
        cx.signal(
            "doc.tracked_deletions",
            Severity::Low,
            format!("{deleted} characters of deleted text kept in tracked changes (extracted)"),
        );
    }
    let mut p = Section::text(
        "field parameters",
        params,
        TextSource::Embedded {
            page: None,
            part: "fields".into(),
        },
    );
    p.forward = false;
    sections.push(p);
    if let Some(i) = archive.find("Preview/PrvText.txt") {
        let raw = archive.read(i, cx)?;
        let mut s = Section::text(
            "preview text",
            script_text(&raw),
            TextSource::Embedded {
                page: None,
                part: "Preview/PrvText.txt".into(),
            },
        );
        s.forward = false;
        sections.push(s);
    }
    if !meta.trim().is_empty() {
        let mut s = Section::new("metadata");
        s.push(
            meta,
            TextSource::Metadata {
                container: "hwpx-metadata",
                field: "Contents/content.hpf".into(),
            },
        );
        sections.push(s);
    }
    let has_text = sections
        .iter()
        .filter(|s| s.forward && s.title != "metadata")
        .any(|s| !s.is_empty());
    // Every BinData entry is a candidate, whatever its name: what it is
    // is decided by its content. OLE objects, executables and archives
    // are reported by `check_entries`.
    let mut media: Vec<usize> = Vec::new();
    for (i, e) in archive.entries.iter().enumerate() {
        cx.tick("hwpx:bindata")?;
        let l = e.name.to_ascii_lowercase();
        if e.is_dir() || e.size == 0 || !l.starts_with("bindata/") {
            continue;
        }
        if PICTURE_EXTENSIONS.iter().any(|x| l.ends_with(x)) || !is_container(&archive.peek(i, cx)?)
        {
            media.push(i);
        }
    }
    media.sort_by(|a, b| archive.entries[*a].name.cmp(&archive.entries[*b].name));
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    for i in media {
        let name = &archive.entries[i].name;
        let location = format!("image {}", short(name));
        let named = PICTURE_EXTENSIONS
            .iter()
            .any(|x| name.to_ascii_lowercase().ends_with(x));
        let data = archive.read(i, cx)?;
        let digest: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&data).into();
        if !seen.insert(digest) {
            continue;
        }
        match picture::classify(&data) {
            // Named like something else and not a picture by its content:
            // never forwarded, reported, not a reason to refuse.
            picture::Kind::Other(what) if !named => cx.image_skipped(
                &location,
                &format!("binary data ({what}) that is not a readable picture"),
            ),
            _ => {
                picture::inspect(cx, &data, &location, !has_text, &mut sections)?;
            }
        }
    }
    Ok(Doc {
        label: "HWPX".into(),
        mime: HWPX_MIME,
        units: Some((section_count, "sections")),
        sections,
    })
}
