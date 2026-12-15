//! OpenDocument (ODT, ODS, ODP): `content.xml`, `styles.xml` (headers,
//! footers, master pages), `meta.xml` and every other XML part (embedded
//! sub-documents `Object N/content.xml` included). Encrypted packages are
//! refused; macros (`Basic/`, `Scripts/`, `office:script`, event
//! listeners) are `doc.script` (High); DDE connections `doc.dde`
//! (High); linked sections / objects external references. Hidden text
//! (`text:hidden-text`, hidden paragraphs, sections and styles with
//! `text:display="none"`) is `doc.hidden_text`; hidden sheets, rows and
//! columns `doc.hidden_content`. Tracked deletions (`text:deletion`) are
//! extracted and `doc.tracked_deletions`. Pictures (`Pictures/`) and the
//! replacement images of embedded objects (`ObjectReplacements/`) are
//! read by their content (`picture.rs`).

use std::collections::{BTreeSet, HashSet};

use super::ooxml::{check_entries, ocr_package_images, MetaText};
use super::sniff::OdfKind;
use super::xml::{self, AllText, Handler, Ns, Start};
use super::zip::{short, Archive};
use super::{Ctx, Doc, Section};
use crate::{MediaError, MediaKind, Severity, TextSource};

/// Style names that hide content (from automatic / common styles).
#[derive(Debug, Default)]
struct HiddenStyles {
    text: HashSet<String>,
    /// Text styles with a near-white colour and no (dark) background.
    white: HashSet<String>,
    tables: HashSet<String>,
}

struct StyleScan<'a> {
    out: &'a mut HiddenStyles,
    cur: Option<(String, String)>,
}

impl Handler for StyleScan<'_> {
    fn start(&mut self, e: &Start<'_>, _cx: &mut Ctx<'_>) {
        if e.is(Ns::OdfStyle, "style") {
            self.cur = Some((
                e.attr("name").unwrap_or("").to_string(),
                e.attr("family").unwrap_or("").to_string(),
            ));
        }
        if let Some((name, family)) = &self.cur {
            if e.is(Ns::OdfStyle, "text-properties") && e.attr("display") == Some("none") {
                self.out.text.insert(name.clone());
            }
            if e.is(Ns::OdfStyle, "text-properties") {
                let lum = |v: &str| {
                    let v = v.trim_start_matches('#');
                    let p = |i: usize| u8::from_str_radix(v.get(i..i + 2)?, 16).ok();
                    Some(super::ooxml::luminance((p(0)?, p(2)?, p(4)?)))
                };
                let white = e.attr("color").and_then(lum).is_some_and(|l| l > 0.9);
                let dark_bg = e
                    .attr("background-color")
                    .and_then(lum)
                    .is_some_and(|l| l < 0.8);
                if white && !dark_bg {
                    self.out.white.insert(name.clone());
                }
            }
            if family == "table"
                && e.is(Ns::OdfStyle, "table-properties")
                && e.attr("display") == Some("false")
            {
                self.out.tables.insert(name.clone());
            }
        }
    }
    fn end(&mut self, ns: Ns, local: &str, _cx: &mut Ctx<'_>) {
        if ns == Ns::OdfStyle && local == "style" {
            self.cur = None;
        }
    }
    fn text(&mut self, _: &str, _: &mut Ctx<'_>) {}
}

struct OdfText<'a> {
    part: String,
    styles: &'a HiddenStyles,
    out: String,
    /// Hidden scope: (stack depth, technique, high).
    hidden: Vec<(usize, &'static str, bool)>,
    depth: usize,
    sheets: usize,
    pages: usize,
    para_hidden: bool,
    para_chars: usize,
    /// Open table cells.
    cells: usize,
    /// Open paragraphs / headings.
    paras: usize,
    /// Text is kept up to this length (the document's collected-text
    /// budget); past it runs are still classified.
    max_out: usize,
    /// Depth of the open `text:deletion` (tracked change), 0 outside.
    deletion: usize,
    /// Depth of the open `office:change-info` (author, date), 0 outside.
    change_info: usize,
    /// Characters of deleted text kept in tracked changes.
    deleted_chars: usize,
}

impl OdfText<'_> {
    fn location(&self) -> String {
        short(&self.part)
    }

    fn room(&self) -> bool {
        self.out.len() < self.max_out
    }
}

impl Handler for OdfText<'_> {
    fn start(&mut self, e: &Start<'_>, cx: &mut Ctx<'_>) {
        self.depth += 1;
        let d = self.depth;
        match (e.ns, e.local) {
            (Ns::OdfText, "s") if self.room() => {
                let n: usize = e.attr("c").and_then(|v| v.parse().ok()).unwrap_or(1);
                self.out.push_str(&" ".repeat(n.min(64)));
            }
            (Ns::OdfText, "tab") => self.out.push('\t'),
            (Ns::OdfText, "line-break") => self.out.push('\n'),
            (Ns::OdfText, "p" | "h") => {
                self.para_hidden = false;
                self.para_chars = 0;
                self.paras += 1;
            }
            (Ns::OdfText, "hidden-text") => {
                if let Some(v) = e.attr("string-value") {
                    let n = v.chars().filter(|c| !c.is_whitespace()).count();
                    cx.hidden.add("hidden text field", n, self.location());
                    self.out.push_str(v);
                    self.out.push(' ');
                }
            }
            (Ns::OdfText, "deletion") if self.deletion == 0 => self.deletion = d,
            (Ns::OdfOffice, "change-info") if self.change_info == 0 => self.change_info = d,
            (Ns::OdfText, "hidden-paragraph") => {
                if e.attr("is-hidden") != Some("false") {
                    self.para_hidden = true;
                }
            }
            (Ns::OdfText, "section") => {
                if e.attr("display") == Some("none")
                    || e.attr("condition").is_some() && e.attr("display") == Some("condition")
                {
                    self.hidden.push((d, "hidden section", true));
                }
            }
            (Ns::OdfText, "section-source") => {
                if let Some(h) = e.attr("href") {
                    if !h.starts_with('#') && !h.starts_with("./") {
                        cx.signal(
                            "doc.external_reference",
                            Severity::High,
                            format!("linked section {} ({})", short(h), self.location()),
                        );
                    }
                }
            }
            (Ns::OdfText, "dde-connection-decl")
            | (Ns::OdfOffice, "dde-source")
            | (Ns::OdfTable, "dde-link") => {
                cx.signal(
                    "doc.dde",
                    Severity::High,
                    format!("DDE connection in {}", self.location()),
                );
            }
            (Ns::OdfOffice, "script" | "scripts") | (Ns::OdfScript, "event-listener") => {
                cx.signal(
                    "doc.script",
                    Severity::High,
                    format!("ODF script / event listener in {}", self.location()),
                );
            }
            (Ns::OdfTable, "table-cell" | "covered-table-cell") => self.cells += 1,
            (Ns::OdfTable, "table") => {
                self.sheets += 1;
                if e.attr("style-name")
                    .is_some_and(|s| self.styles.tables.contains(s))
                {
                    self.hidden.push((d, "hidden sheet", false));
                }
            }
            (Ns::OdfTable, "table-row" | "table-column") => {
                if matches!(e.attr("visibility"), Some("collapse" | "filter")) {
                    self.hidden.push((d, "hidden row / column", false));
                }
            }
            (Ns::OdfTable, "table-source") => {
                cx.signal(
                    "doc.external_reference",
                    Severity::Medium,
                    format!("linked table in {}", self.location()),
                );
            }
            (Ns::OdfDraw, "page") => self.pages += 1,
            (Ns::OdfDraw, "object" | "object-ole" | "image" | "plugin" | "applet") => {
                if let Some(h) = e.attr("href") {
                    let l = h.to_ascii_lowercase();
                    if !(l.starts_with("./")
                        || l.starts_with("pictures/")
                        || l.starts_with('#')
                        || !l.contains(':') && !l.starts_with("..") && !l.starts_with('/'))
                    {
                        let sev = if l.starts_with("file:")
                            || l.starts_with("\\\\")
                            || l.starts_with("smb:")
                            || matches!(e.local, "object" | "object-ole" | "plugin" | "applet")
                        {
                            Severity::High
                        } else {
                            Severity::Medium
                        };
                        cx.signal(
                            "doc.external_reference",
                            sev,
                            format!("external {} {} ({})", e.local, short(h), self.location()),
                        );
                    }
                }
                if matches!(e.local, "object-ole" | "plugin" | "applet") {
                    cx.signal(
                        "doc.embedded_object",
                        Severity::High,
                        format!("{} in {}", e.local, self.location()),
                    );
                }
            }
            _ => {}
        }
        if e.ns == Ns::OdfText {
            if let Some(sn) = e.attr("style-name") {
                if self.styles.text.contains(sn) {
                    self.hidden.push((d, "text with display:none style", true));
                } else if self.styles.white.contains(sn) {
                    self.hidden
                        .push((d, "text coloured like its background", true));
                }
            }
        }
        if e.ns == Ns::OdfPresentation && e.local == "notes" {
            self.out.push_str("\n[notes]\n");
        }
        if e.attr("visibility") == Some("hidden") && e.ns == Ns::OdfDraw {
            self.hidden.push((d, "hidden shape", false));
        }
    }

    fn end(&mut self, ns: Ns, local: &str, cx: &mut Ctx<'_>) {
        match (ns, local) {
            (Ns::OdfText, "p" | "h") => {
                self.paras = self.paras.saturating_sub(1);
                if self.para_hidden && self.para_chars > 0 {
                    cx.hidden
                        .add("hidden paragraph", self.para_chars, self.location());
                }
                if self.cells > 0 {
                    if !self.out.ends_with([' ', '\t', '\n']) {
                        self.out.push(' ');
                    }
                } else {
                    self.out.push('\n');
                }
            }
            (Ns::OdfTable, "table-cell" | "covered-table-cell") => {
                self.cells = self.cells.saturating_sub(1);
                while self.out.ends_with(' ') {
                    self.out.pop();
                }
                self.out.push('\t');
            }
            (Ns::OdfTable, "table-row") => {
                while self.out.ends_with('\t') {
                    self.out.pop();
                }
                self.out.push('\n');
            }
            (Ns::OdfTable, "table") | (Ns::OdfDraw, "page") => self.out.push('\n'),
            _ => {}
        }
        let d = self.depth;
        self.hidden.retain(|(hd, _, _)| *hd < d);
        if self.deletion == d {
            self.deletion = 0;
        }
        if self.change_info == d {
            self.change_info = 0;
        }
        self.depth = self.depth.saturating_sub(1);
    }

    fn text(&mut self, t: &str, cx: &mut Ctx<'_>) {
        // Indentation between structural elements is not content.
        if t.is_empty() || (self.paras == 0 && t.trim().is_empty()) {
            return;
        }
        let n = t.chars().filter(|c| !c.is_whitespace()).count();
        self.para_chars += n;
        if self.deletion > 0 && self.change_info == 0 {
            self.deleted_chars += n;
        }
        if let Some(&(_, why, high)) = self.hidden.last() {
            if high {
                cx.hidden.add(why, n, self.location());
            } else {
                cx.hidden_content.add(why, n, self.location());
            }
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

pub(crate) fn extract(
    cx: &mut Ctx<'_>,
    archive: &Archive<'_>,
    kind: OdfKind,
) -> Result<Doc, MediaError> {
    // Encrypted packages carry manifest:encryption-data.
    if let Some(i) = archive.find("META-INF/manifest.xml") {
        let m = archive.read(i, cx)?;
        let mut h = AllText::default();
        let l = String::from_utf8_lossy(&m).to_ascii_lowercase();
        if l.contains("encryption-data") {
            return Err(MediaError::UnsupportedFormat {
                kind: MediaKind::Document,
                detected: Some(kind.mime()),
                reason: "encrypted OpenDocument files cannot be inspected".into(),
            });
        }
        xml::walk(&m, "META-INF/manifest.xml", true, cx, &mut h)?;
    }
    check_entries(archive, cx)?;
    for e in &archive.entries {
        let l = e.name.to_ascii_lowercase();
        if (l.starts_with("basic/") || l.starts_with("scripts/")) && !e.is_dir() {
            cx.signal(
                "doc.script",
                Severity::High,
                format!("ODF macro / script part {}", short(&e.name)),
            );
        }
    }
    let mut styles = HiddenStyles::default();
    for part in ["styles.xml", "content.xml"] {
        if let Some(i) = archive.find(part) {
            let data = archive.read(i, cx)?;
            let mut h = StyleScan {
                out: &mut styles,
                cur: None,
            };
            xml::walk(&data, part, true, cx, &mut h)?;
        }
    }
    let mut sections = Vec::new();
    let mut done = BTreeSet::new();
    let mut units = None;
    let mut meta = String::new();
    let mut deleted = 0usize;
    let mut names: Vec<(usize, String)> = archive
        .entries
        .iter()
        .enumerate()
        .filter(|(_, e)| !e.is_dir() && e.name.to_ascii_lowercase().ends_with(".xml"))
        .map(|(i, e)| (i, e.name.clone()))
        .collect();
    // content.xml first, then styles.xml, then the rest by name.
    names.sort_by_key(|(_, n)| {
        let l = n.to_ascii_lowercase();
        (
            match l.as_str() {
                "content.xml" => 0,
                "styles.xml" => 1,
                _ => 2,
            },
            l,
        )
    });
    for (i, name) in names {
        let l = name.to_ascii_lowercase();
        if l == "meta-inf/manifest.xml" || l == "settings.xml" || !done.insert(l.clone()) {
            continue;
        }
        cx.deadline.check("document:parts")?;
        let data = archive.read(i, cx)?;
        if l == "meta.xml" {
            let mut h = MetaText::new();
            xml::walk(&data, &name, true, cx, &mut h)?;
            meta.push_str(&h.out);
            continue;
        }
        let mut h = OdfText {
            part: name.clone(),
            styles: &styles,
            out: String::new(),
            hidden: Vec::new(),
            depth: 0,
            sheets: 0,
            pages: 0,
            para_hidden: false,
            para_chars: 0,
            cells: 0,
            paras: 0,
            max_out: cx.text_room(),
            deletion: 0,
            change_info: 0,
            deleted_chars: 0,
        };
        xml::walk(&data, &name, true, cx, &mut h)?;
        cx.use_text(h.out.len());
        deleted += h.deleted_chars;
        if l == "content.xml" {
            let n = match kind {
                OdfKind::Spreadsheet => Some((h.sheets, "sheets")),
                OdfKind::Presentation => Some((h.pages, "slides")),
                OdfKind::Text => None,
            };
            if let Some((count, _)) = n {
                if count > cx.cfg.max_pages as usize {
                    return Err(MediaError::too_large(
                        "pages",
                        u64::from(cx.cfg.max_pages),
                        count as u64,
                    ));
                }
            }
            units = n;
        }
        let title = match l.as_str() {
            "content.xml" => "content".to_string(),
            "styles.xml" => "headers, footers and master pages".to_string(),
            _ => short(&name),
        };
        sections.push(Section::text(
            title,
            h.out,
            TextSource::Embedded {
                page: None,
                part: name.clone(),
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
    if !meta.is_empty() {
        let mut s = Section::new("metadata");
        s.push(
            meta,
            TextSource::Metadata {
                container: "odf-meta",
                field: "meta.xml".into(),
            },
        );
        sections.push(s);
    }
    let has_text = sections
        .iter()
        .filter(|s| s.title != "metadata")
        .any(|s| !s.is_empty());
    let mut media: Vec<usize> = archive
        .entries
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            let l = e.name.to_ascii_lowercase();
            // Pictures, and the replacement images of embedded objects
            // (charts, formulas; no extension: classified by content).
            !e.is_dir()
                && ["pictures/", "objectreplacements/"]
                    .iter()
                    .any(|d| l.starts_with(d) || l.contains(&format!("/{d}")))
        })
        .map(|(i, _)| i)
        .collect();
    media.sort_by(|a, b| archive.entries[*a].name.cmp(&archive.entries[*b].name));
    ocr_package_images(archive, &media, !has_text, cx, &mut sections, "")?;
    Ok(Doc {
        label: kind.label().to_string(),
        mime: kind.mime(),
        units,
        sections,
    })
}
