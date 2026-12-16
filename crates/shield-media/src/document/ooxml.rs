//! Office Open XML (DOCX, XLSX, PPTX).
//!
//! Every XML part of the package is read (the main story first, then the
//! parts it references, then all remaining parts sorted by name), so text
//! in headers, footers, foot- / endnotes, comments, text boxes, charts,
//! diagrams, notes, masters and custom XML is inspected wherever it sits.
//! Relationships are checked for external targets (remote template
//! injection, external OLE / frames / images), the package for macros,
//! OLE / ActiveX objects and nested archives, field codes for DDE.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use super::drawing::inherit::{
    is_halo, Letters, ListStyle, ListStyleReader, Placeholder, SlideText, TextParts, TextPlace,
    TextScan,
};
use super::drawing::table::{SlideStyles, Table, TableStyleScan, TableStyles};
use super::drawing::textbox::{group_fill, TextBox, TextBoxScan};
use super::drawing::word::{
    contradicts, Alike, Both, Hidden, MappingScan, WordColors, WordTableStyles, WordTables, DRAWN,
    STORED,
};
use super::drawing::{style_index, Fill, FillReader, FillSpec, Ink, Rgb, Scheme, Theme, ThemeScan};
use super::sniff::OoxmlKind;
use super::xml::{self, Handler, Ns, Start};
use super::zip::{short, Archive};
use super::{floor_char_boundary, Ctx, Doc, Section};
use crate::{MediaError, MediaKind, Severity, TextSource};

// ---------------------------------------------------------------------------
// OPC plumbing.

/// `[Content_Types].xml`.
#[derive(Debug, Default)]
pub(crate) struct ContentTypes {
    defaults: HashMap<String, String>,
    overrides: HashMap<String, String>,
}

impl ContentTypes {
    pub(crate) fn parse(xml: &[u8], cx: &mut Ctx<'_>) -> Result<Self, MediaError> {
        struct H(ContentTypes);
        impl Handler for H {
            fn start(&mut self, e: &Start<'_>, _cx: &mut Ctx<'_>) {
                match e.local {
                    "Default" => {
                        if let (Some(x), Some(t)) = (e.attr("Extension"), e.attr("ContentType")) {
                            self.0
                                .defaults
                                .insert(x.to_ascii_lowercase(), t.to_string());
                        }
                    }
                    "Override" => {
                        if let (Some(p), Some(t)) = (e.attr("PartName"), e.attr("ContentType")) {
                            self.0.overrides.insert(
                                p.trim_start_matches('/').to_ascii_lowercase(),
                                t.to_string(),
                            );
                        }
                    }
                    _ => {}
                }
            }
            fn end(&mut self, _: Ns, _: &str, _: &mut Ctx<'_>) {}
            fn text(&mut self, _: &str, _: &mut Ctx<'_>) {}
        }
        let mut h = H(ContentTypes::default());
        xml::walk(xml, "[Content_Types].xml", true, cx, &mut h)?;
        Ok(h.0)
    }

    /// Content type of `part` (no leading slash).
    pub(crate) fn of(&self, part: &str) -> Option<&str> {
        let p = part.to_ascii_lowercase();
        if let Some(t) = self.overrides.get(&p) {
            return Some(t);
        }
        let ext = p.rsplit_once('.')?.1;
        self.defaults.get(ext).map(String::as_str)
    }

    fn all(&self) -> impl Iterator<Item = &str> {
        self.defaults
            .values()
            .chain(self.overrides.values())
            .map(String::as_str)
    }
}

/// One relationship.
#[derive(Debug, Clone)]
pub(crate) struct Rel {
    pub id: String,
    /// Last path segment of the relationship type URI.
    pub kind: String,
    /// Resolved part name for internal targets, raw target for external.
    pub target: String,
    pub external: bool,
}

/// Resolves a relationship target relative to the source part.
fn resolve(source: &str, target: &str) -> String {
    let target = target.split('#').next().unwrap_or("");
    if let Some(abs) = target.strip_prefix('/') {
        return abs.to_string();
    }
    let mut parts: Vec<&str> = source.split('/').collect();
    parts.pop();
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

/// Relationship part of `part`.
fn rels_name(part: &str) -> String {
    match part.rsplit_once('/') {
        Some((dir, file)) => format!("{dir}/_rels/{file}.rels"),
        None => format!("_rels/{part}.rels"),
    }
}

/// Parses the relationships of `source` (`""` = package root).
pub(crate) fn rels(
    archive: &Archive<'_>,
    source: &str,
    cx: &mut Ctx<'_>,
) -> Result<Vec<Rel>, MediaError> {
    let name = if source.is_empty() {
        "_rels/.rels".to_string()
    } else {
        rels_name(source)
    };
    let Some(i) = archive.find(&name) else {
        return Ok(Vec::new());
    };
    let data = archive.read(i, cx)?;
    parse_rels(&data, source, &name, cx)
}

fn parse_rels(
    data: &[u8],
    source: &str,
    name: &str,
    cx: &mut Ctx<'_>,
) -> Result<Vec<Rel>, MediaError> {
    struct H<'s> {
        source: &'s str,
        out: Vec<Rel>,
    }
    impl Handler for H<'_> {
        fn start(&mut self, e: &Start<'_>, _cx: &mut Ctx<'_>) {
            if e.local != "Relationship" {
                return;
            }
            let ty = e.attr("Type").unwrap_or("");
            let target = e.attr("Target").unwrap_or("");
            let external = e
                .attr("TargetMode")
                .is_some_and(|m| m.eq_ignore_ascii_case("External"));
            self.out.push(Rel {
                id: e.attr("Id").unwrap_or("").to_string(),
                kind: ty.rsplit('/').next().unwrap_or("").to_string(),
                target: if external {
                    target.to_string()
                } else {
                    resolve(self.source, target)
                },
                external,
            });
        }
        fn end(&mut self, _: Ns, _: &str, _: &mut Ctx<'_>) {}
        fn text(&mut self, _: &str, _: &mut Ctx<'_>) {}
    }
    let mut h = H {
        source,
        out: Vec::new(),
    };
    xml::walk(data, name, true, cx, &mut h)?;
    Ok(h.out)
}

/// The main part named by the package relationships.
pub(crate) fn main_part(
    archive: &Archive<'_>,
    cx: &mut Ctx<'_>,
) -> Result<Option<String>, MediaError> {
    Ok(rels(archive, "", cx)?
        .into_iter()
        .find(|r| r.kind == "officeDocument" && !r.external)
        .map(|r| r.target))
}

fn is_xml_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.ends_with(".xml") || n.ends_with(".vml") || n.ends_with(".svg") || n.ends_with(".rels")
}

// ---------------------------------------------------------------------------
// Package-level checks shared with ODF.

/// File extension of an embedded OOXML / ODF package that is chart data
/// or an embedded document (not opened, not forwarded).
fn is_office_package_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        ".xlsx", ".docx", ".pptx", ".xlsm", ".docm", ".pptm", ".xlsb", ".sldx", ".ods", ".odt",
        ".odp",
    ]
    .iter()
    .any(|e| n.ends_with(e))
}

/// Checks every entry for nested archives, executables, OLE objects and
/// macro / ActiveX parts. Refuses nested archives that are not Office
/// packages.
pub(crate) fn check_entries(archive: &Archive<'_>, cx: &mut Ctx<'_>) -> Result<(), MediaError> {
    for (i, e) in archive.entries.iter().enumerate() {
        cx.tick("document:package")?;
        if e.is_dir() || e.size == 0 {
            continue;
        }
        let lname = e.name.to_ascii_lowercase();
        let file = lname.rsplit('/').next().unwrap_or(&lname);
        if file == "vbaproject.bin" || file == "vbadata.xml" || lname.contains("/macrosheets/") {
            cx.signal(
                "doc.ooxml_macro",
                Severity::High,
                format!("macro part {}", short(&e.name)),
            );
        }
        if lname.contains("activex") {
            cx.signal(
                "doc.embedded_object",
                Severity::High,
                format!("ActiveX control {}", short(&e.name)),
            );
            continue;
        }
        let head = archive.peek(i, cx)?;
        let is_zip = head.starts_with(b"PK\x03\x04");
        let other_archive = [
            &b"7z\xBC\xAF\x27\x1C"[..],
            b"Rar!\x1A\x07",
            b"\x1F\x8B",
            b"BZh",
            b"\xFD7zXZ\x00",
            b"MSCF",
        ]
        .iter()
        .any(|m| head.starts_with(m));
        let exe = head.starts_with(b"MZ") || head.starts_with(b"\x7FELF");
        let magic = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";
        // HWPX stores OLE objects behind a 4-byte length prefix.
        let ole = head.starts_with(magic) || head.get(4..12) == Some(&magic[..]);
        if exe {
            cx.signal(
                "doc.embedded_object",
                Severity::High,
                format!("executable embedded as {}", short(&e.name)),
            );
        } else if ole {
            if file != "vbaproject.bin" {
                // Charts embedded as OLE (HWPX converted from HWP) are Low.
                let data = archive.read(i, cx)?;
                let inner = if data.starts_with(magic) {
                    &data[..]
                } else {
                    &data[4..]
                };
                super::ole::signal_embedded(inner, &short(&e.name), cx);
            }
        } else if is_zip && is_office_package_name(&e.name) {
            cx.signal(
                "doc.ooxml_embedded_package",
                Severity::Low,
                format!(
                    "embedded Office package {} (not opened, not forwarded)",
                    short(&e.name)
                ),
            );
        } else if is_zip || other_archive {
            return Err(MediaError::UnsupportedFormat {
                kind: MediaKind::Document,
                detected: Some("application/zip"),
                reason: format!("nested archive {} is refused", short(&e.name)),
            });
        }
    }
    Ok(())
}

/// Classifies one external relationship.
fn external_rel(r: &Rel, source: &str, cx: &mut Ctx<'_>) {
    let t = r.target.trim().to_ascii_lowercase();
    let local_path = t.starts_with("file:")
        || t.starts_with("\\\\")
        || t.starts_with("//")
        || t.starts_with("smb:")
        || (t.len() > 2 && t.as_bytes()[1] == b':');
    let target = short(&r.target);
    match r.kind.as_str() {
        "hyperlink" if !local_path => {}
        "attachedTemplate" => cx.signal(
            "doc.ooxml_external_template",
            Severity::High,
            format!("external template {target} ({source})"),
        ),
        "oleObject"
        | "frame"
        | "subDocument"
        | "package"
        | "control"
        | "mailMergeSource"
        | "mailMergeHeaderSource"
        | "recipientData"
        | "dataSource" => cx.signal(
            "doc.external_reference",
            Severity::High,
            format!("external {} {target} ({source})", r.kind),
        ),
        _ if local_path => cx.signal(
            "doc.external_reference",
            Severity::High,
            format!(
                "external {} to a local / network path {target} ({source})",
                r.kind
            ),
        ),
        _ => cx.signal(
            "doc.external_reference",
            Severity::Medium,
            format!("external {} {target} ({source})", r.kind),
        ),
    }
}

/// Checks a DOCX field instruction.
pub(crate) fn check_field(instr: &str, part: &str, cx: &mut Ctx<'_>) {
    let t = instr.trim().trim_start_matches('\\');
    let first = t
        .split(|c: char| c.is_whitespace() || c == '"')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    match first.as_str() {
        "DDE" | "DDEAUTO" => cx.signal(
            "doc.dde",
            Severity::High,
            format!("{first} field in {}", short(part)),
        ),
        "INCLUDETEXT" | "INCLUDEPICTURE" | "IMPORT" | "LINK" | "INCLUDE" => {
            let l = t.to_ascii_lowercase();
            if l.contains("http:")
                || l.contains("https:")
                || l.contains("\\\\\\\\")
                || l.contains("file:")
                || l.contains("\\\\")
            {
                cx.signal(
                    "doc.external_field",
                    Severity::Medium,
                    format!("{first} field with a remote path in {}", short(part)),
                );
            }
        }
        _ => {}
    }
}

/// DDE in a spreadsheet formula: `app|'topic'!item` or `DDE(`.
fn formula_dde(f: &str) -> bool {
    let u = f.to_ascii_uppercase();
    if u.contains("DDEAUTO") || u.contains("DDE(") {
        return true;
    }
    // app|'topic'!  /  app|topic!
    if let Some(p) = f.find('|') {
        let before = &f[..p];
        let app_ok = before
            .chars()
            .rev()
            .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '.')
            .count()
            > 0;
        return app_ok && f[p..].contains('!');
    }
    false
}

// ---------------------------------------------------------------------------
// Text handler for WordprocessingML / DrawingML / generic parts.

/// Run formatting that matters for visibility.
#[derive(Debug, Clone, Default, PartialEq)]
struct RunProps {
    vanish: Option<bool>,
    /// Half-points.
    sz: Option<u32>,
    /// `Some(None)`: automatic, also over the colour of a style.
    color: Option<Option<Both<Rgb>>>,
    /// Fill and outline of the letters by a text effect (`w14:textFill`,
    /// `w14:textOutline`).
    letters: Option<Fill>,
    line: Option<Fill>,
    /// A shadow or glow (`w14:shadow`, `w14:glow`).
    halo: Option<Fill>,
    /// Highlight (`Some(None)`: none) and shading behind the run.
    highlight: Option<Option<Rgb>>,
    shade: Option<Both<Fill>>,
    /// Shading of the paragraph (from its style).
    para: Option<Both<Fill>>,
}

impl RunProps {
    fn merge_from(&mut self, base: &RunProps) {
        if self.vanish.is_none() {
            self.vanish = base.vanish;
        }
        if self.sz.is_none() {
            self.sz = base.sz;
        }
        // A colour given nearer to the text goes before an inherited
        // effect.
        if self.color.is_none() {
            self.letters = self.letters.or(base.letters);
            self.color = base.color;
        }
        self.line = self.line.or(base.line);
        self.halo = self.halo.or(base.halo);
        self.highlight = self.highlight.or(base.highlight);
        self.shade = self.shade.or(base.shade);
        self.para = self.para.or(base.para);
    }

    /// The letters of the run, if it says how they are drawn.
    fn ink(&self) -> Option<Both<Ink>> {
        let line = self.line.unwrap_or(Fill::Clear);
        let ink = |fill| Ink {
            fill,
            line,
            // Part of the shading below.
            highlight: Fill::Clear,
            halo: self.halo.unwrap_or(Fill::Clear),
        };
        let Some(letters) = self.letters else {
            return self.color.flatten().map(|c| c.map(Fill::Solid).map(ink));
        };
        let drawn = ink(letters);
        // Without the text effects the plain colour is shown.
        let stored = self
            .color
            .flatten()
            .map(|c| c[STORED])
            .filter(|c| match letters {
                Fill::Solid(l) | Fill::Veil(l, _) => contradicts(*c, l),
                _ => true,
            });
        let plain = stored.map(|c| Ink {
            fill: Fill::Solid(c),
            line: Fill::Clear,
            highlight: Fill::Clear,
            halo: Fill::Clear,
        });
        Some([drawn, plain.unwrap_or(drawn)])
    }

    /// What lies behind the run itself.
    fn behind(&self) -> Both<Fill> {
        match self.highlight.flatten() {
            Some(c) => [Fill::Solid(c); 2],
            None => self.shade.unwrap_or([Fill::Clear; 2]),
        }
    }
}

/// `styles.xml` of a DOCX: style id -> run properties (basedOn resolved).
#[derive(Debug, Default)]
struct Styles {
    /// The document's theme colours.
    colors: WordColors,
    tables: WordTableStyles,
    defaults: RunProps,
    styles: HashMap<String, (RunProps, Option<String>)>,
    /// The style of paragraphs that name none.
    default_para: Option<String>,
}

impl Styles {
    fn get(&self, id: &str) -> RunProps {
        let mut out = RunProps::default();
        let mut cur = Some(id.to_string());
        let mut seen = 0;
        while let Some(c) = cur {
            seen += 1;
            if seen > 16 {
                break;
            }
            match self.styles.get(&c) {
                Some((p, based)) => {
                    out.merge_from(p);
                    cur = based.clone();
                }
                None => break,
            }
        }
        out
    }
}

pub(super) fn hex_color(v: &str) -> Option<Rgb> {
    let v = v.trim().trim_start_matches('#');
    // Byte slicing below: only ASCII hex digits (a value from the file
    // may hold multi-byte characters).
    if !v.is_ascii() {
        return None;
    }
    let v = if v.len() == 8 { &v[2..] } else { v };
    if v.len() != 6 {
        return None;
    }
    let p = |i: usize| u8::from_str_radix(&v[i..i + 2], 16).ok();
    Some((p(0)?, p(2)?, p(4)?))
}

fn highlight_color(v: &str) -> Option<Rgb> {
    Some(match v {
        "none" => return None,
        "white" => (255, 255, 255),
        "yellow" => (255, 255, 0),
        "green" => (0, 255, 0),
        "cyan" => (0, 255, 255),
        "magenta" => (255, 0, 255),
        "blue" => (0, 0, 255),
        "red" => (255, 0, 0),
        "darkBlue" => (0, 0, 128),
        "darkCyan" => (0, 128, 128),
        "darkGreen" => (0, 128, 0),
        "darkMagenta" => (128, 0, 128),
        "darkRed" => (128, 0, 0),
        "darkYellow" => (128, 128, 0),
        "darkGray" => (128, 128, 128),
        "lightGray" => (192, 192, 192),
        "black" => (0, 0, 0),
        _ => return None,
    })
}

pub(crate) fn luminance((r, g, b): Rgb) -> f32 {
    (0.2126 * f32::from(r) + 0.7152 * f32::from(g) + 0.0722 * f32::from(b)) / 255.0
}

fn on_off(e: &Start<'_>) -> bool {
    !matches!(e.attr("val"), Some("0" | "false" | "off"))
}

/// Normalised letters / digits, for comparing alternate content.
fn norm(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// What a slide's text-colour check knows about the slide's surroundings:
/// the background inherited from its layout / master and the theme
/// colours (scheme names after the master's colour map).
#[derive(Debug, Clone, Default)]
struct SlideLook {
    inherited_bg: Option<Fill>,
    /// The layout or master draws pictures or filled shapes (below the
    /// slide's own content).
    drawn: bool,
    /// The text is a collection of building blocks for other pages.
    blocks: bool,
    scheme: Scheme,
    /// The theme's fill styles.
    theme: Rc<Theme>,
    /// The presentation's table styles.
    tables: Rc<TableStyles>,
    /// What text without a colour of its own inherits.
    text: SlideText,
}

/// Where a DrawingML fill applies.
#[derive(Debug, Clone, Copy)]
enum FillSlot {
    Run,
    /// Properties of text in a paragraph (`a:pPr/a:defRPr`).
    Paragraph,
    /// The outline of the letters.
    Line,
    Highlight,
    /// A shadow or glow of the letters, and of a shape.
    Halo,
    ShapeHalo,
    /// The same of a Word run.
    WordLetters,
    WordLine,
    WordHalo,
    Shape,
    /// What shapes in a group with a group fill take.
    Group,
    Background,
    /// A table cell, a whole table.
    Cell,
    Table,
    /// The colour a reference to a theme style (`p:bgRef`, `a:fillRef`)
    /// gives it.
    StyleColor,
    /// The colour of the font reference in a shape's style.
    Font,
}

/// A background as a layout or master writes it.
#[derive(Debug)]
struct Background {
    /// Theme fill style; `None`: `fill` is the background itself.
    style: Option<u32>,
    /// The fill, or the colour given to the style.
    fill: FillSpec,
}

/// Names a colour map gives a meaning to, and the theme colour each has
/// without one.
const MAPPED: [(&str, &str); 12] = [
    ("bg1", "lt1"),
    ("tx1", "dk1"),
    ("bg2", "lt2"),
    ("tx2", "dk2"),
    ("accent1", "accent1"),
    ("accent2", "accent2"),
    ("accent3", "accent3"),
    ("accent4", "accent4"),
    ("accent5", "accent5"),
    ("accent6", "accent6"),
    ("hlink", "hlink"),
    ("folHlink", "folHlink"),
];

/// Background, colour map and whether anything is drawn, of a slide
/// layout or master (and the colour map override of a slide).
#[derive(Debug, Default)]
struct LookScan {
    bg: Option<Background>,
    in_bg: bool,
    /// `p:bgRef` being read: its theme style.
    bg_ref: Option<u32>,
    /// The background fill being read.
    bg_fill: Option<FillReader>,
    clr_map: HashMap<String, String>,
    in_sppr: bool,
    drawn: bool,
    scan: TextScan,
    /// Placeholders and text styles, when the part is read.
    text: Rc<TextParts>,
}

impl Handler for LookScan {
    fn start(&mut self, e: &Start<'_>, _cx: &mut Ctx<'_>) {
        self.scan.start(e);
        if let Some(f) = &mut self.bg_fill {
            f.start(e);
        } else if self.in_bg && self.bg.is_none() {
            self.bg_fill = FillReader::open(e);
        }
        match (e.ns, e.local) {
            (Ns::P, "bg") => self.in_bg = true,
            (Ns::P, "bgRef") if self.in_bg => {
                self.bg_ref = Some(e.attr("idx").map_or(u32::MAX, style_index));
            }
            // Colours of an effect are not the background's.
            (Ns::A, "effectLst" | "effectDag") => self.in_bg = false,
            (Ns::P, "clrMap") | (Ns::A, "overrideClrMapping") => {
                for (k, _) in MAPPED {
                    if let Some(v) = e.attr(k).filter(|v| v.len() <= 16) {
                        self.clr_map.insert(k.to_string(), v.to_string());
                    }
                }
            }
            (Ns::P, "pic" | "graphicFrame") => self.drawn = true,
            (Ns::P, "spPr") => self.in_sppr = true,
            (Ns::A, "solidFill" | "gradFill" | "blipFill" | "pattFill" | "grpFill")
                if self.in_sppr =>
            {
                self.drawn = true;
            }
            (Ns::A, "fillRef") if e.attr("idx").is_some_and(|v| v != "0") => self.drawn = true,
            _ => {}
        }
    }
    fn end(&mut self, ns: Ns, local: &str, _cx: &mut Ctx<'_>) {
        self.scan.end();
        if self.bg_fill.as_mut().is_some_and(FillReader::end) {
            // Without a fill the background is inherited.
            self.bg = self
                .bg_fill
                .take()
                .and_then(FillReader::finish)
                .filter(|f| *f != FillSpec::Clear)
                .map(|fill| Background {
                    style: self.bg_ref,
                    fill,
                });
        }
        match (ns, local) {
            (Ns::P, "bg") => self.in_bg = false,
            (Ns::P, "bgRef") => {
                // A style without a colour.
                if self.bg.is_none() && self.bg_ref.is_some_and(|i| i != 1001) {
                    self.bg = Some(Background {
                        style: self.bg_ref,
                        fill: FillSpec::Other,
                    });
                }
                self.bg_ref = None;
            }
            (Ns::P, "spPr") => self.in_sppr = false,
            _ => {}
        }
    }
    fn text(&mut self, _: &str, _: &mut Ctx<'_>) {}
}

/// The parts a slide takes its look from.
#[derive(Debug, Clone)]
struct LookParts {
    layout: Rc<LookScan>,
    master: Rc<LookScan>,
    theme: Rc<Theme>,
}

impl LookParts {
    /// The look of a slide on this layout; `map` is the slide's own
    /// colour map.
    fn look(&self, map: Option<&HashMap<String, String>>) -> SlideLook {
        let scheme_of = |map: &HashMap<String, String>| {
            let colors = &self.theme.colors;
            let mut scheme = colors.clone();
            for (k, d) in MAPPED {
                let v = map.get(k).map_or(d, String::as_str);
                match colors.get(v) {
                    Some(c) => scheme.insert(k.to_string(), *c),
                    None => scheme.remove(k),
                };
            }
            scheme
        };
        let scheme = scheme_of(map.unwrap_or(&self.master.clr_map));
        let resolve = |b: &Background, scheme: &Scheme| {
            let f = b.fill.resolve(scheme, Fill::Unknown);
            match b.style {
                Some(i) => match self.theme.style_fill(i, f, scheme) {
                    Fill::Clear => Fill::Unknown,
                    f => f,
                },
                None => f,
            }
        };
        let inherited_bg = match (&self.layout.bg, &self.master.bg) {
            // A layout may map the colours of its own drawing.
            (Some(b), _) if map.is_none() && !self.layout.clr_map.is_empty() => {
                Some(resolve(b, &scheme_of(&self.layout.clr_map)))
            }
            (Some(b), _) | (None, Some(b)) => Some(resolve(b, &scheme)),
            (None, None) => None,
        };
        SlideLook {
            blocks: false,
            inherited_bg,
            drawn: self.layout.drawn || self.master.drawn,
            scheme,
            theme: self.theme.clone(),
            tables: Rc::default(),
            text: SlideText {
                layout: self.layout.text.clone(),
                master: self.master.text.clone(),
                presentation: Rc::default(),
                layout_scheme: (map.is_none() && !self.layout.clr_map.is_empty())
                    .then(|| Rc::new(scheme_of(&self.layout.clr_map))),
            },
        }
    }
}

/// Layouts, masters and themes read so far, by part name: each part is
/// read once, however many slides and layouts share it.
#[derive(Debug, Default)]
struct Looks {
    layouts: HashMap<String, (LookParts, SlideLook)>,
    masters: HashMap<String, Rc<LookScan>>,
    themes: HashMap<String, Rc<Theme>>,
    tables: Rc<TableStyles>,
    /// The text style of the presentation.
    text: Rc<TextParts>,
}

fn look_scan(
    archive: &Archive<'_>,
    part: &str,
    cx: &mut Ctx<'_>,
) -> Result<Rc<LookScan>, MediaError> {
    let mut h = LookScan::default();
    if let Some(i) = archive.find(part) {
        let data = archive.read(i, cx)?;
        xml::walk(&data, part, true, cx, &mut h)?;
    }
    let bg = h.bg.as_ref().map_or(0, |b| b.fill.held());
    h.text = Rc::new(std::mem::take(&mut h.scan).parts);
    cx.hold(512 + 96 * h.clr_map.len() + bg + h.text.held())?;
    Ok(Rc::new(h))
}

impl Looks {
    /// With the table styles of the presentation (`part`) and its text
    /// style.
    fn new(
        archive: &Archive<'_>,
        part: Option<&str>,
        text: TextParts,
        cx: &mut Ctx<'_>,
    ) -> Result<Self, MediaError> {
        let mut h = TableStyleScan::default();
        if let Some((part, i)) = part.and_then(|p| Some((p, archive.find(p)?))) {
            let data = archive.read(i, cx)?;
            xml::walk(&data, part, true, cx, &mut h)?;
        }
        cx.hold(h.styles.held() + text.held())?;
        Ok(Self {
            tables: Rc::new(h.styles),
            text: Rc::new(text),
            ..Self::default()
        })
    }

    fn theme(
        &mut self,
        archive: &Archive<'_>,
        part: &str,
        cx: &mut Ctx<'_>,
    ) -> Result<Rc<Theme>, MediaError> {
        if let Some(t) = self.themes.get(part) {
            return Ok(t.clone());
        }
        let mut h = ThemeScan::default();
        if let Some(i) = archive.find(part) {
            let data = archive.read(i, cx)?;
            xml::walk(&data, part, true, cx, &mut h)?;
        }
        cx.hold(h.theme.held())?;
        let t = Rc::new(h.theme);
        self.themes.insert(part.to_string(), t.clone());
        Ok(t)
    }

    /// The look of `slide` (its part `data`): the inherited background,
    /// the theme colours and the theme's fill styles for the text-colour
    /// check. Missing parts give an empty look (nothing is classified).
    fn slide(
        &mut self,
        archive: &Archive<'_>,
        all_rels: &BTreeMap<String, Vec<Rel>>,
        slide: &str,
        data: &[u8],
        cx: &mut Ctx<'_>,
    ) -> Result<SlideLook, MediaError> {
        let rel_of = |part: &str, kind: &str| -> Option<String> {
            all_rels
                .get(part)?
                .iter()
                .find(|r| r.kind == kind && !r.external)
                .map(|r| r.target.clone())
        };
        let Some(layout) = rel_of(slide, "slideLayout") else {
            return Ok(SlideLook::default());
        };
        if !self.layouts.contains_key(&layout) {
            let lay = look_scan(archive, &layout, cx)?;
            let master = rel_of(&layout, "slideMaster");
            let mas = match &master {
                Some(m) => match self.masters.get(m) {
                    Some(m) => m.clone(),
                    None => {
                        let s = look_scan(archive, m, cx)?;
                        self.masters.insert(m.clone(), s.clone());
                        s
                    }
                },
                None => Rc::default(),
            };
            let theme = match master.as_deref().and_then(|m| rel_of(m, "theme")) {
                Some(t) => self.theme(archive, &t, cx)?,
                None => Rc::default(),
            };
            let parts = LookParts {
                layout: lay,
                master: mas,
                theme,
            };
            let mut look = parts.look(None);
            look.tables = self.tables.clone();
            look.text.presentation = self.text.clone();
            cx.hold(64 * (look.scheme.len() + 1))?;
            self.layouts.insert(layout.clone(), (parts, look));
        }
        let Some((parts, look)) = self.layouts.get(&layout).cloned() else {
            return Ok(SlideLook::default());
        };
        // Colours of the slide's own. The map is written after the
        // content it applies to, so a slide that has one is read twice.
        let utf16 = data.starts_with(b"\xFF\xFE") || data.starts_with(b"\xFE\xFF");
        let map = if utf16 || memchr::memmem::find(data, b"overrideClrMapping").is_some() {
            let mut h = LookScan::default();
            xml::walk(data, slide, true, cx, &mut h)?;
            Some(h.clr_map).filter(|m| !m.is_empty())
        } else {
            None
        };
        let over = match rel_of(slide, "themeOverride") {
            Some(t) => Some(self.theme(archive, &t, cx)?),
            None => None,
        };
        if map.is_none() && over.is_none() {
            return Ok(look);
        }
        let parts = LookParts {
            theme: match over {
                Some(o) => Rc::new(parts.theme.overridden(&o)),
                None => parts.theme,
            },
            ..parts
        };
        let mut look = parts.look(map.as_ref());
        look.tables = self.tables.clone();
        look.text.presentation = self.text.clone();
        Ok(look)
    }
}

/// Profile of the part being read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Profile {
    /// DOCX stories and generic parts.
    Generic,
    /// A PPTX slide (`size` = slide size in EMU for off-slide checks).
    Slide { cx: i64, cy: i64 },
    /// Slide masters / layouts / notes masters (template prompts).
    Master,
}

/// A shape of a slide while it is read.
#[derive(Debug, Default)]
struct Shape {
    /// Its fill; `None`: not given.
    fill: Option<Fill>,
    /// Something was drawn before it (it may lie on a picture or shape).
    over_drawn: bool,
    /// The placeholder it fills.
    ph: Option<Placeholder>,
    /// The colour of the font reference in its style.
    font: Option<Fill>,
    /// Its shadow or glow.
    halo: Option<Fill>,
}

/// The state of a Word story around a text box, which has paragraphs, runs
/// and tables of its own.
struct Around {
    in_rpr: bool,
    in_ppr: bool,
    in_tcpr: bool,
    run: RunProps,
    run_style: Option<String>,
    para_style: Option<String>,
    para_fill: Option<Both<Fill>>,
    tables: WordTables,
    text_box: Option<TextBox>,
}

struct Frame {
    ns: Ns,
    local: String,
    had_text: bool,
}

/// Text extractor for WordprocessingML, DrawingML, PresentationML and any
/// other XML.
struct OfficeText<'s> {
    part: String,
    location: String,
    profile: Profile,
    styles: &'s Styles,
    page_bg: Option<Both<Rgb>>,
    out: String,
    stack: Vec<Frame>,
    // Word run state.
    in_rpr: bool,
    in_ppr: bool,
    in_tcpr: bool,
    /// Open `w:rPrChange`, `w:pPrChange`, ...: formatting from before a
    /// tracked change, which no longer applies (it holds no text).
    in_change: usize,
    run: RunProps,
    run_style: Option<String>,
    para_style: Option<String>,
    para_fill: Option<Both<Fill>>,
    word_tables: WordTables,
    /// The text boxes of the story in order, and the number begun.
    boxes: Vec<TextBox>,
    next_box: usize,
    /// The text box being read, and what each open one interrupted.
    text_box: Option<TextBox>,
    around: Vec<Around>,
    // DrawingML run size (hundredths of a point).
    a_sz: Option<u32>,
    // Hidden scopes (depth at which they started).
    hidden_shape: Option<(usize, &'static str, bool)>,
    // Fields.
    field_instr: Option<String>,
    in_instr: bool,
    // Alternate content: (choice text, choice start, fallback start).
    alt: Vec<(Option<String>, usize, Option<usize>)>,
    // Shape geometry (slides).
    shape_off: Option<(i64, i64)>,
    shape_depth: Option<usize>,
    group_depth: usize,
    deleted_chars: usize,
    /// The part is an XLSX pivot cache (definition or records): its
    /// values are attributes.
    pivot_cache: bool,
    // DrawingML text colour check (slides).
    look: SlideLook,
    /// Colour of the current `a:r` (from its `a:rPr`).
    a_color: Option<Fill>,
    a_line: Option<Fill>,
    a_highlight: Fill,
    a_halo: Option<Fill>,
    /// The last element is an effect that surrounds the letters.
    halo_read: bool,
    /// The run is a link (`Some(true)`: and keeps its own colour).
    a_link: Option<bool>,
    /// Level of the current `a:p`, and a colour its properties give.
    level: usize,
    para_color: Option<Fill>,
    /// The list style of the current text body, and the one being read.
    list: ListStyle,
    list_reader: Option<ListStyleReader>,
    /// What text of the current paragraph inherits (worked out when there
    /// is some), and whether that goes before a table style.
    letters: Option<(Letters, bool)>,
    /// The fill being read and where it applies.
    fill: Option<(FillSlot, FillReader)>,
    /// Each open `p:sp` (innermost last).
    shapes: Vec<Shape>,
    /// The fill of each group around, innermost last.
    groups: Vec<Fill>,
    /// The slide's own background.
    slide_bg: Option<Fill>,
    /// The colour given to the theme style being read (`p:bgRef`, or
    /// `a:fillRef` of a shape) and the number of the latter.
    style_color: Option<Fill>,
    shape_style: Option<u32>,
    bg_style: Option<u32>,
    /// The table being read, and the table styles resolved for this
    /// slide.
    table: Option<Table>,
    table_styles: SlideStyles,
    /// The open `p:graphicFrame` holds a table; tables read so far.
    frame_table: bool,
    tables: usize,
    /// Pictures, charts and filled shapes on the slide (text over the
    /// slide background may sit on one of them).
    slide_drawn: bool,
    /// Characters of text coloured like the slide background (decided at
    /// the end of the part: High unless something is drawn on the slide).
    like_bg: usize,
    /// The same for text in table cells without a fill.
    cell_like_bg: usize,
    /// Text is kept up to this length (the document's collected-text
    /// budget); past it runs are still classified.
    max_out: usize,
}

impl<'s> OfficeText<'s> {
    fn new(part: &str, location: String, profile: Profile, styles: &'s Styles) -> Self {
        Self {
            part: part.to_string(),
            location,
            profile,
            styles,
            page_bg: None,
            out: String::new(),
            stack: Vec::new(),
            in_rpr: false,
            in_ppr: false,
            in_tcpr: false,
            in_change: 0,
            run: RunProps::default(),
            run_style: None,
            para_style: None,
            para_fill: None,
            word_tables: WordTables::default(),
            boxes: Vec::new(),
            next_box: 0,
            text_box: None,
            around: Vec::new(),
            a_sz: None,
            hidden_shape: None,
            field_instr: None,
            in_instr: false,
            alt: Vec::new(),
            shape_off: None,
            shape_depth: None,
            group_depth: 0,
            deleted_chars: 0,
            pivot_cache: part.to_ascii_lowercase().contains("pivotcache/"),
            look: SlideLook::default(),
            a_color: None,
            a_line: None,
            a_highlight: Fill::Clear,
            a_halo: None,
            halo_read: false,
            a_link: None,
            level: 0,
            para_color: None,
            list: ListStyle::default(),
            list_reader: None,
            letters: None,
            fill: None,
            shapes: Vec::new(),
            groups: Vec::new(),
            slide_bg: None,
            style_color: None,
            shape_style: None,
            bg_style: None,
            table: None,
            table_styles: SlideStyles::default(),
            frame_table: false,
            tables: 0,
            slide_drawn: false,
            like_bg: 0,
            cell_like_bg: 0,
            max_out: usize::MAX,
        }
    }

    fn in_elem(&self, ns: Ns, local: &str) -> bool {
        self.stack.iter().any(|f| f.ns == ns && f.local == local)
    }

    fn effective_run(&self) -> RunProps {
        let mut p = self.run.clone();
        if let Some(s) = &self.run_style {
            p.merge_from(&self.styles.get(s));
        }
        if let Some(s) = self
            .para_style
            .as_ref()
            .or(self.styles.default_para.as_ref())
        {
            p.merge_from(&self.styles.get(s));
        }
        // A table style goes before the defaults only.
        if p.color.is_none() && p.letters.is_none() {
            match self.word_tables.text() {
                Some([Fill::Solid(a), Fill::Solid(b)]) => p.color = Some(Some([a, b])),
                Some(_) => p.color = Some(None),
                None => {}
            }
        }
        p.merge_from(&self.styles.defaults);
        p
    }

    fn room(&self) -> bool {
        self.out.len() < self.max_out
    }

    fn cell_end(&mut self) {
        while self.out.ends_with(' ') {
            self.out.pop();
        }
        self.out.push('\t');
    }

    fn newline(&mut self) {
        if !self.out.is_empty() && !self.out.ends_with('\n') {
            self.out.push('\n');
        }
    }

    /// One line of text held in an attribute (`prefix` then the value):
    /// classified like run text of the enclosing scope, kept within the
    /// text budget.
    fn attr_line(&mut self, prefix: &str, v: &str, cx: &mut Ctx<'_>) {
        let v = v.trim();
        if v.is_empty() {
            return;
        }
        let n = v.chars().filter(|c| !c.is_whitespace()).count();
        if let Some((_, why, high)) = self.hidden_shape {
            if high {
                cx.hidden.add(why, n, self.location.clone());
            } else {
                cx.hidden_content.add(why, n, self.location.clone());
            }
        }
        if !self.room() {
            return;
        }
        self.newline();
        self.out.push_str(prefix);
        self.out.push_str(v);
        self.out.push('\n');
    }

    /// Hidden-text accounting for a piece of run text.
    fn classify(&mut self, t: &str, cx: &mut Ctx<'_>) {
        let n = t.chars().filter(|c| !c.is_whitespace()).count();
        if n == 0 {
            return;
        }
        if let Some((_, why, high)) = self.hidden_shape {
            if high {
                cx.hidden.add(why, n, self.location.clone());
            } else {
                cx.hidden_content.add(why, n, self.location.clone());
            }
        }
        let top = self.stack.last().map(|f| (f.ns, f.local.as_str()));
        match top {
            Some((Ns::W, "t" | "delText")) => {
                let p = self.effective_run();
                if p.vanish == Some(true) {
                    cx.hidden
                        .add("vanished text (w:vanish)", n, self.location.clone());
                } else if p.sz.is_some_and(|s| s < 4) {
                    cx.hidden
                        .add("tiny text (< 2 pt)", n, self.location.clone());
                } else if let Some(ink) = p.ink().or_else(|| self.box_ink(&p)) {
                    if ink[DRAWN].transparent() {
                        self.unseen("transparent text", n, ink[DRAWN].haloed(Fill::Unknown), cx);
                        return;
                    }
                    self.classify_word(&p, ink, n, cx);
                }
            }
            Some((Ns::A, "t")) if self.table.as_ref().is_some_and(Table::merged_away) => {
                cx.hidden.add(
                    "text in a merged table cell that is not shown",
                    n,
                    self.location.clone(),
                );
            }
            Some((Ns::A, "t")) if self.a_sz.is_some_and(|s| s < 200) => {
                cx.hidden
                    .add("tiny text (< 2 pt)", n, self.location.clone());
            }
            Some((Ns::A, "t")) if matches!(self.profile, Profile::Slide { .. }) => {
                let (ink, styled) = self.slide_ink();
                if ink.transparent() {
                    self.unseen("transparent text", n, ink.haloed(Fill::Unknown), cx);
                    return;
                }
                if ink.covered() {
                    if ink.vanishes_on(Fill::Unknown) {
                        let halo = ink.haloed(ink.highlight);
                        self.unseen("text coloured like its highlight", n, halo, cx);
                    }
                    return;
                }
                if let Some(t) = &mut self.table {
                    // Judged when the fill of the cell is known.
                    t.text(ink, styled, n);
                    return;
                }
                if self.in_elem(Ns::P, "graphicFrame") {
                    return;
                }
                let slide = self.slide_bg.or(self.look.inherited_bg);
                let slide = slide.unwrap_or(Fill::Unknown);
                let (fill, over_drawn) = self
                    .shapes
                    .last()
                    .map_or((None, false), |s| (s.fill, s.over_drawn));
                let fill = fill.unwrap_or(Fill::Clear);
                let under = fill.over(slide);
                if !ink.vanishes_on(under) {
                    return;
                }
                match fill {
                    _ if ink.haloed(under) => {
                        self.unseen("text coloured like what is under it", n, true, cx);
                    }
                    Fill::Clear => self.like_bg += n,
                    Fill::Veil(..) if over_drawn => cx.hidden_content.add(
                        "text coloured like its translucent shape, over a picture or shape?",
                        n,
                        self.location.clone(),
                    ),
                    // The text's own shape is filled: its background.
                    _ => cx.hidden.add(
                        "text coloured like its shape fill",
                        n,
                        self.location.clone(),
                    ),
                }
            }
            _ => {}
        }
    }

    /// The letters of text in a text box that has no colour from a run or a
    /// style: those of the font reference of the box. An automatic colour
    /// is a colour in this sense.
    fn box_ink(&self, p: &RunProps) -> Option<Both<Ink>> {
        let fill = self.text_box?.font.filter(|_| p.color.is_none())?;
        Some(
            [Ink {
                fill,
                line: p.line.unwrap_or(Fill::Clear),
                highlight: Fill::Clear,
                halo: p.halo.unwrap_or(Fill::Clear),
            }; 2],
        )
    }

    /// Starts a text box of a Word story.
    fn enter_box(&mut self) {
        let text_box = self.boxes.get(self.next_box).copied();
        self.next_box += 1;
        let mut text_box = text_box.unwrap_or(TextBox {
            fill: Fill::Unknown,
            font: None,
            over_drawn: true,
        });
        // It may lie on the shading of the paragraph or cell it is in.
        let shading = self.para_fill.or(self.effective_run().para);
        text_box.over_drawn |= shading.is_some_and(|f| f[DRAWN] != Fill::Clear)
            || self.word_tables.fill(DRAWN) != [None; 2]
            || self.text_box.is_some_and(|b| b.fill != Fill::Clear);
        self.around.push(Around {
            in_rpr: std::mem::take(&mut self.in_rpr),
            in_ppr: std::mem::take(&mut self.in_ppr),
            in_tcpr: std::mem::take(&mut self.in_tcpr),
            run: std::mem::take(&mut self.run),
            run_style: self.run_style.take(),
            para_style: self.para_style.take(),
            para_fill: self.para_fill.take(),
            tables: self.word_tables.enter_box(),
            text_box: self.text_box.replace(text_box),
        });
    }

    /// Ends a text box: the text around it goes on.
    fn end_box(&mut self) {
        let Some(a) = self.around.pop() else { return };
        self.in_rpr = a.in_rpr;
        self.in_ppr = a.in_ppr;
        self.in_tcpr = a.in_tcpr;
        self.run = a.run;
        self.run_style = a.run_style;
        self.para_style = a.para_style;
        self.para_fill = a.para_fill;
        self.word_tables.resume(a.tables);
        self.text_box = a.text_box;
    }

    /// Text whose letters are not seen: Medium if it has a shadow or glow
    /// that may show them.
    fn unseen(&self, what: &'static str, n: usize, halo: bool, cx: &mut Ctx<'_>) {
        if halo {
            let what = "text seen only by its shadow or glow, if at all";
            cx.hidden_content.add(what, n, self.location.clone());
        } else {
            cx.hidden.add(what, n, self.location.clone());
        }
    }

    /// How the text of the current run of a slide is drawn, and whether
    /// its colour is a default that a table style goes before.
    fn slide_ink(&mut self) -> (Ink, bool) {
        let (letters, strong) = match self.letters {
            Some(l) => l,
            None => {
                let shape = self.shapes.last().filter(|_| self.table.is_none());
                let place = TextPlace {
                    ph: shape.and_then(|s| s.ph),
                    list: &self.list,
                    font: shape.and_then(|s| s.font),
                    level: self.level,
                };
                let l = self.look.text.letters(&place, &self.look.scheme);
                *self.letters.insert(l)
            }
        };
        let mut styled = false;
        let mut fill = match (self.a_color, self.para_color) {
            (Some(f), _) => f,
            // Not every application reads these properties.
            (None, Some(p)) => p.either(letters.fill),
            (None, None) => {
                styled = !strong;
                letters.fill
            }
        };
        if self.a_link == Some(false) {
            // Drawn in the link colour of the theme, though older
            // applications keep a colour of its own.
            let link = self.look.scheme.get("hlink");
            let link = link.map_or(Fill::Unknown, |c| Fill::Solid(*c));
            fill = match self.a_color {
                Some(own) => own.either(link),
                None => link,
            };
            styled = false;
        }
        let ink = Ink {
            fill,
            line: self.a_line.unwrap_or(letters.line),
            highlight: self.a_highlight,
            // The effects of a shape without a fill are those of its text.
            halo: match (self.a_halo, self.shapes.last()) {
                (Some(h), _) => h,
                (None, Some(s))
                    if s.halo.is_some() && s.fill.unwrap_or(Fill::Clear) == Fill::Clear =>
                {
                    s.halo.unwrap_or(Fill::Clear)
                }
                _ => letters.halo,
            },
        };
        (ink, styled)
    }

    /// The fill a shape of a slide takes from its placeholder.
    fn inherit_fill(&mut self) {
        let Some(top) = self.shapes.last().filter(|s| s.fill.is_none()) else {
            return;
        };
        let text = &self.look.text;
        let fill = top
            .ph
            .and_then(|ph| text.shape_fill(ph, &self.look.theme, &self.look.scheme));
        if let Some(f) = fill {
            self.set_fill(FillSlot::Shape, f);
        }
    }

    /// Compares `n` characters of a Word story with what is under them,
    /// by both readings of the colours.
    fn classify_word(&mut self, p: &RunProps, ink: Both<Ink>, n: usize, cx: &mut Ctx<'_>) {
        let page = self.page_bg.unwrap_or([(255, 255, 255); 2]);
        let para = self.para_fill.or(p.para).unwrap_or([Fill::Clear; 2]);
        let alike = [DRAWN, STORED].map(|r| {
            let below = match self.text_box {
                Some(b) => b.fill.over(Fill::Solid(page[r])),
                None => Fill::Solid(page[r]),
            };
            let behind = p.behind()[r].over(para[r]);
            // If another row follows in the table, if none does.
            let cell = self.word_tables.fill(r);
            cell.map(|f| {
                let shading = behind.over(f.unwrap_or(Fill::Clear));
                if !ink[r].vanishes_on(shading.over(below)) {
                    return None;
                }
                let halo = ink[r].haloed(shading.over(below));
                Some(match self.text_box {
                    _ if halo => Alike::Haloed,
                    _ if r == STORED => Alike::Stored,
                    None if shading == Fill::Clear && self.look.blocks => Alike::Block,
                    Some(b) if shading == Fill::Clear => match b.fill {
                        Fill::Clear | Fill::Veil(..) if b.over_drawn => Alike::Page,
                        Fill::Clear => Alike::Background,
                        _ => Alike::TextBox,
                    },
                    _ => Alike::Background,
                })
            })
        });
        // Hidden as drawn goes before hidden as stored.
        let [more, last] = [0, 1].map(|l| alike[DRAWN][l].or(alike[STORED][l]));
        if more == last {
            if let Some(why) = more {
                let mut found = Hidden::default();
                found[why as usize] = n;
                self.like_word_bg(found, cx);
            }
            return;
        }
        for (why, last) in [(more, false), (last, true)] {
            if let Some(why) = why {
                self.word_tables.defer(n, last, why);
            }
        }
    }

    /// Text of a Word story coloured like what is under it.
    fn like_word_bg(&mut self, found: Hidden, cx: &mut Ctx<'_>) {
        for (why, n) in Alike::ALL.into_iter().zip(found) {
            if n == 0 {
                continue;
            }
            let (tally, what) = match why {
                Alike::Background => (&mut cx.hidden, "text coloured like its background"),
                Alike::TextBox => (&mut cx.hidden, "text coloured like its text box"),
                Alike::Page => (
                    &mut cx.hidden_content,
                    "text coloured like the page, in a text box without an opaque fill, over a picture or shape?",
                ),
                Alike::Block => (
                    &mut cx.hidden_content,
                    "text of a building block coloured like an empty page",
                ),
                Alike::Haloed => (
                    &mut cx.hidden_content,
                    "text seen only by its shadow or glow, if at all",
                ),
                Alike::Stored => (
                    &mut cx.hidden_content,
                    "text coloured like its background by its stored colours, not by the theme",
                ),
            };
            tally.add(what, n, self.location.clone());
        }
    }

    /// Ends a slide: text coloured like the slide background is hidden
    /// (High) on a slide where nothing else is drawn, Medium where a
    /// picture or filled shape may be below it.
    fn finish_slide(&mut self, cx: &mut Ctx<'_>) {
        // A table is drawn over or under other text, not under its own.
        for (n, drawn) in [
            (self.like_bg, self.slide_drawn || self.tables > 0),
            (self.cell_like_bg, self.slide_drawn || self.tables > 1),
        ] {
            if n == 0 {
                continue;
            }
            if drawn {
                cx.hidden_content.add(
                    "text coloured like the slide background, over a picture or shape?",
                    n,
                    self.location.clone(),
                );
            } else {
                cx.hidden.add(
                    "text coloured like the slide background",
                    n,
                    self.location.clone(),
                );
            }
        }
        self.like_bg = 0;
        self.cell_like_bg = 0;
    }

    /// Ends a table row (`last`: the table ends with it).
    fn finish_table_row(&mut self, last: bool, cx: &mut Ctx<'_>) {
        let Some(t) = &mut self.table else { return };
        let found = t.finish_row(
            last,
            &mut self.table_styles,
            &self.look.theme,
            &self.look.scheme,
            self.slide_bg.or(self.look.inherited_bg),
        );
        self.cell_like_bg += found.on_slide;
        if found.haloed > 0 {
            self.unseen("text coloured like its table cell", found.haloed, true, cx);
        }
        if found.in_cell > 0 {
            cx.hidden.add(
                "text coloured like its table cell",
                found.in_cell,
                self.location.clone(),
            );
        }
    }

    /// The fill of theme style `idx` with the colour just read.
    fn style_fill(&mut self, idx: u32) -> Fill {
        let color = self.style_color.take().unwrap_or(Fill::Unknown);
        self.look.theme.style_fill(idx, color, &self.look.scheme)
    }

    /// End of a shape's `a:fillRef`: the theme style fills a shape that
    /// has no fill of its own.
    fn end_shape_style(&mut self) {
        let Some(idx) = self.shape_style.take() else {
            return;
        };
        if self.shapes.last().is_some_and(|s| s.fill.is_none()) {
            let f = self.style_fill(idx);
            if f != Fill::Clear {
                self.set_fill(FillSlot::Shape, f);
            }
        }
    }

    /// End of the slide's `p:bgRef`.
    fn end_bg_style(&mut self) {
        let Some(idx) = self.bg_style.take() else {
            return;
        };
        // The plain colour style without a colour: as inherited.
        if idx == 1001 && self.style_color.is_none() {
            return;
        }
        self.slide_bg = Some(match self.style_fill(idx) {
            Fill::Clear => Fill::Unknown,
            f => f,
        });
    }

    /// Where a fill inside the element at the top of the stack applies.
    fn fill_slot(&self) -> Option<FillSlot> {
        let parent = self.stack.last()?;
        if !matches!(self.profile, Profile::Slide { .. }) {
            return match (parent.ns, parent.local.as_str()) {
                (Ns::W14, "textFill") if self.in_rpr => Some(FillSlot::WordLetters),
                (Ns::W14, "textOutline") if self.in_rpr => Some(FillSlot::WordLine),
                (Ns::W14, "shadow" | "glow") if self.in_rpr && self.halo_read => {
                    Some(FillSlot::WordHalo)
                }
                _ => None,
            };
        }
        match (parent.ns, parent.local.as_str()) {
            (Ns::A, "rPr") => Some(FillSlot::Run),
            (Ns::A, "defRPr") => Some(FillSlot::Paragraph),
            (Ns::A, "highlight") => Some(FillSlot::Highlight),
            (Ns::A, "ln") => {
                let above = self.stack.iter().rev().nth(1)?;
                (above.ns == Ns::A && above.local == "rPr").then_some(FillSlot::Line)
            }
            (Ns::A, "outerShdw" | "innerShdw" | "prstShdw" | "glow") if self.halo_read => {
                let of = self.stack.iter().rev().nth(2)?;
                match (of.ns, of.local.as_str()) {
                    (Ns::A, "rPr") => Some(FillSlot::Halo),
                    (Ns::P, "spPr") => Some(FillSlot::ShapeHalo),
                    _ => None,
                }
            }
            (Ns::P, "spPr") => Some(FillSlot::Shape),
            (Ns::P, "grpSpPr") => Some(FillSlot::Group),
            (Ns::P, "bgPr") => Some(FillSlot::Background),
            (Ns::A, "tcPr") => Some(FillSlot::Cell),
            (Ns::A, "tblPr") => Some(FillSlot::Table),
            (Ns::P, "bgRef") => Some(FillSlot::StyleColor),
            (Ns::A, "fillRef") if self.shape_style.is_some() => Some(FillSlot::StyleColor),
            (Ns::A, "fontRef") if self.in_elem(Ns::P, "sp") => Some(FillSlot::Font),
            _ => None,
        }
    }

    fn set_fill(&mut self, slot: FillSlot, f: Fill) {
        match slot {
            FillSlot::Run => self.a_color = Some(f),
            FillSlot::Line => self.a_line = Some(f),
            FillSlot::Highlight => self.a_highlight = f,
            FillSlot::Halo => self.a_halo = Some(f),
            FillSlot::ShapeHalo => {
                if let Some(top) = self.shapes.last_mut() {
                    top.halo = Some(f);
                }
            }
            FillSlot::WordHalo => self.run.halo = Some(f),
            FillSlot::WordLetters => self.run.letters = Some(f),
            FillSlot::WordLine => self.run.line = Some(f),
            FillSlot::Shape => {
                let drawn = self.slide_drawn || self.tables > 0;
                if let Some(top) = self.shapes.last_mut() {
                    top.fill = Some(f);
                    top.over_drawn = drawn;
                }
                if f != Fill::Clear {
                    self.slide_drawn = true;
                }
            }
            FillSlot::Group => {
                if let Some(top) = self.groups.last_mut() {
                    *top = f;
                }
            }
            FillSlot::Background => self.slide_bg = Some(f),
            FillSlot::Cell => {
                if let Some(t) = &mut self.table {
                    t.cell_fill(f);
                }
            }
            FillSlot::Table => {
                if let Some(t) = &mut self.table {
                    t.table_fill(f);
                }
            }
            FillSlot::StyleColor => self.style_color = Some(f),
            FillSlot::Paragraph => self.para_color = Some(f),
            FillSlot::Font => {
                if let Some(top) = self.shapes.last_mut() {
                    top.font = Some(f);
                }
            }
        }
    }
}

impl Handler for OfficeText<'_> {
    fn start(&mut self, e: &Start<'_>, cx: &mut Ctx<'_>) {
        let depth = self.stack.len();
        let change = e.ns == Ns::W && e.local.ends_with("PrChange");
        if change || self.in_change > 0 {
            self.in_change += usize::from(change);
            self.stack.push(Frame {
                ns: e.ns,
                local: e.local.to_string(),
                had_text: false,
            });
            return;
        }
        let slide = matches!(self.profile, Profile::Slide { .. });
        if let Some(l) = &mut self.list_reader {
            l.start(e);
        } else if let Some((_, f)) = &mut self.fill {
            f.start(e);
        } else if let Some(slot) = self.fill_slot() {
            self.fill = FillReader::open(e).map(|f| (slot, f));
        }
        // Its colour is its first child.
        self.halo_read = is_halo(e);
        match (e.ns, e.local) {
            (Ns::W, "r") => {
                self.run = RunProps::default();
                self.run_style = None;
            }
            (Ns::W, "p") => {
                self.para_style = None;
                self.para_fill = None;
            }
            (Ns::W, "rPr") => {
                // Paragraph-mark properties (w:pPr/w:rPr) do not apply to runs.
                self.in_rpr = !self.in_ppr;
            }
            (Ns::W, "pPr") => self.in_ppr = true,
            (Ns::W, "txbxContent") => self.enter_box(),
            (Ns::W, "tcPr") => self.in_tcpr = true,
            (Ns::W, "vanish" | "specVanish") if self.in_rpr => self.run.vanish = Some(on_off(e)),
            (Ns::W, "sz") if self.in_rpr => {
                self.run.sz = e.attr("val").and_then(|v| v.parse().ok());
            }
            (Ns::W, "color") if self.in_rpr => {
                self.run.color = self.styles.colors.text(e);
            }
            (Ns::W, "highlight") if self.in_rpr => {
                self.run.highlight = e.attr("val").map(highlight_color);
            }
            (Ns::W, "shd") => {
                let fill = self.styles.colors.shading(e);
                if self.in_rpr {
                    self.run.shade = Some(fill);
                } else if self.in_tcpr {
                    self.word_tables.shade(fill);
                } else if self.stack.last().is_some_and(|f| f.local == "pPr") {
                    self.para_fill = Some(fill);
                }
            }
            (Ns::W, "rStyle") if self.in_rpr => {
                self.run_style = e.attr("val").map(str::to_string);
            }
            (Ns::W, "pStyle") if self.in_ppr => {
                self.para_style = e.attr("val").map(str::to_string);
            }
            (Ns::W, "background") => {
                self.page_bg = self.styles.colors.page(e);
            }
            (Ns::W, "tab") if !self.in_ppr => self.out.push('\t'),
            (Ns::W, "br" | "cr") => self.out.push('\n'),
            (Ns::W, "noBreakHyphen") => self.out.push('-'),
            (Ns::W, "fldChar") => match e.attr("fldCharType") {
                Some("begin") => self.field_instr = Some(String::new()),
                Some("separate" | "end") => {
                    if let Some(instr) = self.field_instr.take() {
                        check_field(&instr, &self.part, cx);
                    }
                }
                _ => {}
            },
            (Ns::W, "instrText" | "delInstrText") => self.in_instr = true,
            (Ns::W, "fldSimple") => {
                if let Some(instr) = e.attr("instr") {
                    check_field(instr, &self.part, cx);
                }
                if let Some(instr) = e.attr("instr").filter(|_| self.room()) {
                    self.newline();
                    self.out.push_str(instr.trim());
                    self.out.push('\n');
                }
            }
            (Ns::A, "rPr" | "defRPr" | "endParaRPr") => {
                if e.local == "rPr" {
                    self.a_sz = e.attr("sz").and_then(|v| v.parse().ok());
                    self.a_color = None;
                    self.a_line = None;
                    self.a_halo = None;
                    self.a_link = None;
                    self.a_highlight = Fill::Clear;
                }
            }
            (Ns::A | Ns::P, "txBody") if slide => {
                self.list = ListStyle::default();
                if e.ns == Ns::P {
                    self.inherit_fill();
                }
            }
            (Ns::A, "lstStyle") if slide && self.list_reader.is_none() => {
                self.list_reader = Some(ListStyleReader::default());
            }
            (Ns::A, "p") => {
                self.level = 0;
                self.para_color = None;
                self.letters = None;
            }
            (Ns::A, "pPr") => {
                self.level = e
                    .attr("lvl")
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
            }
            (Ns::P, "ph") => {
                if let Some(s) = self.shapes.last_mut() {
                    s.ph = Some(Placeholder::parse(e));
                }
            }
            (Ns::Other, "hlinkClr") if self.a_link.is_some() => {
                self.a_link = Some(e.attr("val") == Some("tx"));
            }
            // A field without run properties has no colour of its own.
            (Ns::A, "r" | "fld") => {
                self.a_color = None;
                self.a_line = None;
                self.a_halo = None;
                self.a_link = None;
                self.a_highlight = Fill::Clear;
            }
            (Ns::A, "br") => self.out.push('\n'),
            (Ns::A, "tab") => self.out.push('\t'),
            (Ns::P, "sp" | "pic" | "graphicFrame" | "cxnSp") => {
                if self.group_depth == 0 && self.shape_depth.is_none() {
                    self.shape_depth = Some(depth);
                    self.shape_off = None;
                }
            }
            (Ns::P, "grpSp") => {
                self.group_depth += 1;
                // Without a fill of its own it has none.
                self.groups.push(Fill::Clear);
            }
            (Ns::A, "off") if self.shape_depth.is_some() && self.shape_off.is_none() => {
                let x = e.attr("x").and_then(|v| v.parse().ok()).unwrap_or(0);
                let y = e.attr("y").and_then(|v| v.parse().ok()).unwrap_or(0);
                self.shape_off = Some((x, y));
            }
            (Ns::A, "ext") if self.shape_depth.is_some() => {
                if let (Profile::Slide { cx: sw, cy: sh }, Some((x, y))) =
                    (self.profile, self.shape_off)
                {
                    let w: i64 = e.attr("cx").and_then(|v| v.parse().ok()).unwrap_or(0);
                    let h: i64 = e.attr("cy").and_then(|v| v.parse().ok()).unwrap_or(0);
                    let outside = x >= sw || y >= sh || x + w <= 0 || y + h <= 0;
                    if outside && self.hidden_shape.is_none() {
                        self.hidden_shape =
                            Some((self.shape_depth.unwrap_or(depth), "off-slide shape", false));
                    }
                }
            }
            (Ns::Mc, "AlternateContent") => self.alt.push((None, self.out.len(), None)),
            (Ns::Mc, "Choice") => {
                if let Some(top) = self.alt.last_mut() {
                    top.1 = self.out.len();
                }
            }
            (Ns::Mc, "Fallback") => {
                let len = self.out.len();
                if let Some(top) = self.alt.last_mut() {
                    top.2 = Some(len);
                }
            }
            _ => {}
        }
        // Table state for the same check in Word stories.
        if e.ns == Ns::W {
            let mut up = self.stack.iter().rev().map(|f| f.local.as_str());
            let (parent, above) = (up.next().unwrap_or(""), up.next().unwrap_or(""));
            let n = self
                .word_tables
                .start(e, parent, above, &self.styles.tables);
            self.like_word_bg(n, cx);
        }
        // Slide drawing state for the text-colour check.
        match (e.ns, e.local) {
            (Ns::P, "sp") => self.shapes.push(Shape::default()),
            (Ns::P, "pic") => self.slide_drawn = true,
            (Ns::P, "graphicFrame") => self.frame_table = false,
            (Ns::A, "tbl") if matches!(self.profile, Profile::Slide { .. }) => {
                self.frame_table = true;
                self.table = Some(Table::default());
            }
            (Ns::A, _) if self.table.is_some() => {
                if e.local == "tr" {
                    self.finish_table_row(false, cx);
                }
                if let Some(t) = &mut self.table {
                    t.start(e);
                }
            }
            (Ns::A, "fillRef")
                if self
                    .stack
                    .last()
                    .is_some_and(|f| f.ns == Ns::P && f.local == "style") =>
            {
                self.shape_style = e.attr("idx").map(style_index);
                self.style_color = None;
            }
            (Ns::P, "bgRef") => {
                self.bg_style = Some(e.attr("idx").map_or(u32::MAX, style_index));
                self.style_color = None;
            }
            _ => {}
        }
        // Text held in attributes: hyperlink tooltips (DOCX, DrawingML),
        // document variables (DOCX settings), pivot cache values (XLSX).
        match (e.ns, e.local) {
            (Ns::W, "hyperlink") | (Ns::A, "hlinkClick" | "hlinkHover" | "hlinkMouseOver") => {
                if e.local == "hlinkClick" && self.stack.last().is_some_and(|f| f.local == "rPr") {
                    self.a_link = Some(false);
                }
                if let Some(v) = e.attr("tooltip") {
                    self.attr_line("tooltip: ", v, cx);
                }
            }
            (Ns::W, "docVar") => {
                if let Some(v) = e.attr("val") {
                    let name = e.attr("name").unwrap_or("");
                    self.attr_line(&format!("document variable {}: ", name.trim()), v, cx);
                }
            }
            (Ns::S, "s" | "cacheField") if self.pivot_cache => {
                let k = if e.local == "s" { "v" } else { "name" };
                if let Some(v) = e.attr(k) {
                    self.attr_line("", v, cx);
                }
            }
            _ => {}
        }
        // Hidden drawings / shapes.
        if matches!(e.local, "docPr" | "cNvPr") {
            if e.attr("hidden").is_some_and(|v| v == "1" || v == "true")
                && self.hidden_shape.is_none()
            {
                self.hidden_shape = Some((depth.saturating_sub(2), "hidden shape", false));
            }
            for k in ["descr", "title"] {
                if let Some(v) = e.attr(k).filter(|v| !v.trim().is_empty()) {
                    let n = v.chars().filter(|c| !c.is_whitespace()).count();
                    if let Some((_, why, false)) = self.hidden_shape {
                        cx.hidden_content.add(why, n, self.location.clone());
                    }
                    if !self.room() {
                        continue;
                    }
                    self.newline();
                    self.out.push_str("alt: ");
                    self.out.push_str(v.trim());
                    self.out.push('\n');
                }
            }
        }
        if e.ns == Ns::V {
            if let Some(style) = e.attr("style") {
                let s = style.to_ascii_lowercase().replace(' ', "");
                if (s.contains("visibility:hidden") || s.contains("display:none"))
                    && self.hidden_shape.is_none()
                {
                    self.hidden_shape = Some((depth, "hidden VML shape", true));
                }
            }
            for k in ["alt", "title"] {
                if let Some(v) = e.attr(k).filter(|v| !v.trim().is_empty() && self.room()) {
                    self.newline();
                    self.out.push_str("alt: ");
                    self.out.push_str(v.trim());
                    self.out.push('\n');
                }
            }
        }
        if e.is(Ns::P, "sld") && e.attr("show").is_some_and(|v| v == "0" || v == "false") {
            self.hidden_shape = Some((0, "hidden slide", false));
        }
        self.stack.push(Frame {
            ns: e.ns,
            local: e.local.to_string(),
            had_text: false,
        });
    }

    fn end(&mut self, ns: Ns, local: &str, cx: &mut Ctx<'_>) {
        let frame = self.stack.pop();
        let depth = self.stack.len();
        if self.in_change > 0 {
            self.in_change -= usize::from(ns == Ns::W && local.ends_with("PrChange"));
            return;
        }
        if let Some(l) = &mut self.list_reader {
            if l.end() {
                let read = self.list_reader.take().map(ListStyleReader::finish);
                self.list = read.unwrap_or_default();
            }
        } else if self.fill.as_mut().is_some_and(|(_, f)| f.end()) {
            if let Some((slot, f)) = self.fill.take() {
                if let Some(f) = f.finish() {
                    let f = match (f, slot) {
                        (FillSpec::Group, FillSlot::Shape) => group_fill(&self.groups, 0),
                        (FillSpec::Group, FillSlot::Group) => group_fill(&self.groups, 1),
                        (f, _) => f.resolve(&self.look.scheme, Fill::Unknown),
                    };
                    self.set_fill(slot, f);
                }
            }
        }
        if let Some(t) = self.table.as_mut().filter(|_| ns == Ns::A) {
            t.end(local);
        }
        match (ns, local) {
            (Ns::A, "fillRef") => self.end_shape_style(),
            (Ns::P, "bgRef") => self.end_bg_style(),
            (Ns::W, "rPr") => self.in_rpr = false,
            (Ns::W, "pPr") => self.in_ppr = false,
            (Ns::W, "tcPr") => self.in_tcpr = false,
            (Ns::W, "txbxContent") => self.end_box(),
            (Ns::W, "tc") => {
                self.word_tables.end_cell();
                self.cell_end();
            }
            (Ns::W, "tr") | (Ns::A, "tr") => {
                while self.out.ends_with('\t') || self.out.ends_with(' ') {
                    self.out.pop();
                }
                self.newline();
            }
            (Ns::A, "tc") => {
                if let Some(t) = &mut self.table {
                    t.end_cell();
                }
                self.cell_end();
            }
            (Ns::W, "tbl") => {
                let n = self.word_tables.end_table();
                self.like_word_bg(n, cx);
            }
            (Ns::A, "tbl") => {
                self.finish_table_row(true, cx);
                self.table = None;
            }
            (Ns::P, "graphicFrame") => {
                if self.frame_table {
                    self.tables += 1;
                } else {
                    self.slide_drawn = true;
                }
            }
            (Ns::W, "p") | (Ns::A, "p") => {
                // Paragraphs inside a table cell stay on the row's line.
                if self.in_elem(Ns::W, "tc") || self.in_elem(Ns::A, "tc") {
                    if !self.out.ends_with([' ', '\t', '\n']) && !self.out.is_empty() {
                        self.out.push(' ');
                    }
                } else {
                    self.newline();
                }
            }
            (Ns::W, "instrText" | "delInstrText") => {
                self.in_instr = false;
                self.out.push(' ');
            }
            (Ns::P, "grpSp") => {
                self.group_depth = self.group_depth.saturating_sub(1);
                self.groups.pop();
            }
            (Ns::P, "sp") => {
                self.shapes.pop();
            }
            (Ns::Mc, "Choice") => {
                if let Some(top) = self.alt.last_mut() {
                    let start = floor_char_boundary(&self.out, top.1);
                    top.0 = Some(self.out[start..].to_string());
                }
            }
            (Ns::Mc, "Fallback") => {
                if let Some((choice, _, Some(fb_start))) = self.alt.last().cloned() {
                    let fb_start = floor_char_boundary(&self.out, fb_start);
                    let fb = norm(&self.out[fb_start..]);
                    let choice = choice.as_deref().map(norm).unwrap_or_default();
                    if fb.is_empty() || fb == choice {
                        // The usual case: the fallback repeats the choice.
                        self.out.truncate(fb_start);
                    } else if !choice.is_empty() {
                        cx.signal(
                            "doc.alternate_content_differs",
                            Severity::Medium,
                            format!(
                                "mc:Fallback text differs from mc:Choice in {}",
                                short(&self.part)
                            ),
                        );
                    }
                }
            }
            (Ns::Mc, "AlternateContent") => {
                self.alt.pop();
            }
            _ => {}
        }
        if self.shape_depth == Some(depth)
            && matches!(
                (ns, local),
                (Ns::P, "sp" | "pic" | "graphicFrame" | "cxnSp")
            )
        {
            self.shape_depth = None;
            self.shape_off = None;
        }
        if let Some((d, _, _)) = self.hidden_shape {
            if depth <= d && !matches!(self.profile, Profile::Slide { .. } if d == 0) {
                self.hidden_shape = None;
            }
        }
        if let Some(f) = frame {
            let inline = matches!(
                (f.ns, f.local.as_str()),
                (Ns::W, "t" | "delText" | "instrText" | "delInstrText")
                    | (Ns::A, "t")
                    | (Ns::S, "t")
            );
            if f.had_text && !inline {
                self.newline();
            }
        }
    }

    fn text(&mut self, t: &str, cx: &mut Ctx<'_>) {
        let top = self.stack.last().map(|f| (f.ns, f.local.clone()));
        let Some((ns, local)) = top else { return };
        let run_text = matches!(
            (ns, local.as_str()),
            (Ns::W, "t" | "delText" | "instrText" | "delInstrText") | (Ns::A, "t") | (Ns::S, "t")
        );
        if !run_text && t.trim().is_empty() {
            return;
        }
        if self.in_instr {
            if let Some(f) = self.field_instr.as_mut() {
                f.push_str(t);
            }
        }
        if ns == Ns::W && local == "delText" {
            self.deleted_chars += t.chars().count();
        }
        if self.profile == Profile::Master && self.in_elem(Ns::P, "ph") {
            // unreachable: ph is empty; kept for clarity
        }
        if ns == Ns::A && local == "tableStyleId" {
            if let Some(table) = &mut self.table {
                table.style_text(t);
            }
        }
        self.classify(t, cx);
        if !self.room() {
            return;
        }
        if run_text {
            self.out.push_str(t);
        } else {
            self.out.push_str(t.trim());
        }
        if let Some(f) = self.stack.last_mut() {
            f.had_text = true;
        }
    }

    fn comment(&mut self, t: &str, cx: &mut Ctx<'_>) {
        if t.trim().is_empty() {
            return;
        }
        let n = t.chars().filter(|c| !c.is_whitespace()).count();
        cx.hidden_content
            .add("XML comment", n, self.location.clone());
        if !self.room() {
            return;
        }
        self.newline();
        self.out.push_str(t.trim());
        self.out.push('\n');
    }
}

fn read_styles(
    archive: &Archive<'_>,
    part: Option<&str>,
    colors: WordColors,
    cx: &mut Ctx<'_>,
) -> Result<Styles, MediaError> {
    struct H {
        s: Styles,
        cur: Option<(String, RunProps, Option<String>)>,
        in_rpr: bool,
        in_ppr: bool,
        in_default: bool,
        /// The text effect being read and its fill.
        effect: Option<FillSlot>,
        fill: Option<FillReader>,
        scheme: Scheme,
    }
    impl H {
        /// The run properties being read.
        fn run(&mut self) -> Option<&mut RunProps> {
            if self.in_default {
                Some(&mut self.s.defaults)
            } else {
                self.cur.as_mut().map(|c| &mut c.1)
            }
        }
    }
    impl Handler for H {
        fn start(&mut self, e: &Start<'_>, _cx: &mut Ctx<'_>) {
            if let Some(f) = &mut self.fill {
                f.start(e);
                return;
            }
            if e.ns == Ns::W14 && self.in_rpr {
                match e.local {
                    "textFill" => self.effect = Some(FillSlot::WordLetters),
                    "textOutline" => self.effect = Some(FillSlot::WordLine),
                    "shadow" | "glow" => {
                        self.effect = is_halo(e).then_some(FillSlot::WordHalo);
                    }
                    _ if self.effect.is_some() => self.fill = FillReader::open(e),
                    _ => {}
                }
            }
            if e.ns != Ns::W {
                return;
            }
            self.s.tables.start(e, &self.s.colors);
            match e.local {
                "style" => {
                    self.cur = e
                        .attr("styleId")
                        .map(|id| (id.to_string(), RunProps::default(), None));
                    let default = matches!(e.attr("default"), Some("1" | "true" | "on"));
                    if default && e.attr("type") == Some("paragraph") {
                        self.s.default_para = e.attr("styleId").map(str::to_string);
                    }
                }
                "pPr" => self.in_ppr = true,
                "shd" if self.in_ppr && !self.in_rpr => {
                    let shading = self.s.colors.shading(e);
                    if let Some(p) = self.run() {
                        p.para = Some(shading);
                    }
                }
                "rPrDefault" | "pPrDefault" => self.in_default = true,
                "basedOn" => {
                    if let Some(c) = self.cur.as_mut() {
                        c.2 = e.attr("val").map(str::to_string);
                    }
                }
                "rPr" => self.in_rpr = true,
                "vanish" | "specVanish" | "sz" | "color" | "highlight" | "shd" if self.in_rpr => {
                    let (color, shading) = (self.s.colors.text(e), self.s.colors.shading(e));
                    if let Some(p) = self.run() {
                        match e.local {
                            "vanish" | "specVanish" => p.vanish = Some(on_off(e)),
                            "sz" => p.sz = e.attr("val").and_then(|v| v.parse().ok()),
                            "color" => p.color = color,
                            "highlight" => p.highlight = e.attr("val").map(highlight_color),
                            _ => p.shade = Some(shading),
                        }
                    }
                }
                _ => {}
            }
        }
        fn end(&mut self, ns: Ns, local: &str, _cx: &mut Ctx<'_>) {
            if let Some(f) = &mut self.fill {
                if f.end() {
                    let spec = self.fill.take().and_then(FillReader::finish);
                    let read = spec.map(|s| s.resolve(&self.scheme, Fill::Unknown));
                    let effect = self.effect;
                    if let Some(p) = self.run() {
                        match effect {
                            Some(FillSlot::WordLine) => p.line = read,
                            Some(FillSlot::WordHalo) => p.halo = read,
                            _ => p.letters = read,
                        }
                    }
                }
                return;
            }
            if ns == Ns::W14 && matches!(local, "textFill" | "textOutline" | "shadow" | "glow") {
                self.effect = None;
            }
            if ns != Ns::W {
                return;
            }
            self.s.tables.end(local);
            match local {
                "style" => {
                    if let Some((id, p, b)) = self.cur.take() {
                        self.s.styles.insert(id, (p, b));
                    }
                }
                "pPr" => self.in_ppr = false,
                "rPrDefault" | "pPrDefault" => self.in_default = false,
                "rPr" => self.in_rpr = false,
                _ => {}
            }
        }
        fn text(&mut self, _: &str, _: &mut Ctx<'_>) {}
    }
    let s = Styles {
        colors,
        ..Styles::default()
    };
    let Some((part, i)) = part.and_then(|p| Some((p, archive.find(p)?))) else {
        return Ok(s);
    };
    let data = archive.read(i, cx)?;
    let mut h = H {
        scheme: s.colors.scheme(),
        s,
        cur: None,
        in_rpr: false,
        in_ppr: false,
        in_default: false,
        effect: None,
        fill: None,
    };
    xml::walk(&data, part, true, cx, &mut h)?;
    Ok(h.s)
}

/// The theme colours of a DOCX, after the mapping in its settings, and the
/// look its drawings take from the theme.
fn word_colors(
    archive: &Archive<'_>,
    main_rels: &[Rel],
    cx: &mut Ctx<'_>,
) -> Result<(WordColors, SlideLook), MediaError> {
    let mut read = |kind: &str, h: &mut dyn Handler| -> Result<(), MediaError> {
        let part = main_rels.iter().find(|r| r.kind == kind && !r.external);
        if let Some((part, i)) = part.and_then(|r| Some((&r.target, archive.find(&r.target)?))) {
            let data = archive.read(i, cx)?;
            xml::walk(&data, part, true, cx, h)?;
        }
        Ok(())
    };
    let mut theme = ThemeScan::default();
    read("theme", &mut theme)?;
    let mut mapping = MappingScan::default();
    read("settings", &mut mapping)?;
    cx.hold(theme.theme.held())?;
    let colors = WordColors::new(&theme.theme, &mapping.map);
    let look = SlideLook {
        scheme: colors.scheme(),
        theme: Rc::new(theme.theme),
        // A picture in a header may lie under the text of the body.
        drawn: archive
            .entries
            .iter()
            .any(|e| e.name.to_ascii_lowercase().contains("/media/")),
        ..SlideLook::default()
    };
    Ok((colors, look))
}

/// The styles of a Word document, what its pages look like, and the part
/// with the styles.
fn word_styles(
    archive: &Archive<'_>,
    rels: &[Rel],
    cx: &mut Ctx<'_>,
) -> Result<(Styles, SlideLook, Option<String>), MediaError> {
    let part = rels.iter().find(|r| r.kind == "styles" && !r.external);
    let part = part.map(|r| r.target.clone());
    let (colors, look) = word_colors(archive, rels, cx)?;
    let styles = read_styles(archive, part.as_deref(), colors, cx)?;
    Ok((styles, look, part))
}

/// Extracts one part with [`OfficeText`].
fn office_text(
    archive: &Archive<'_>,
    part: &str,
    location: String,
    profile: Profile,
    styles: &Styles,
    look: SlideLook,
    cx: &mut Ctx<'_>,
) -> Result<(String, usize), MediaError> {
    let Some(i) = archive.find(part) else {
        return Ok((String::new(), 0));
    };
    let data = archive.read(i, cx)?;
    part_text(&data, part, location, profile, styles, look, cx)
}

/// Whether a part may hold Word text boxes (UTF-16 parts are not searched).
fn has_text_boxes(data: &[u8]) -> bool {
    data.starts_with(b"\xFF\xFE")
        || data.starts_with(b"\xFE\xFF")
        || memchr::memmem::find(data, b"txbxContent").is_some()
}

/// [`office_text`] of a part already read.
fn part_text(
    data: &[u8],
    part: &str,
    location: String,
    profile: Profile,
    styles: &Styles,
    look: SlideLook,
    cx: &mut Ctx<'_>,
) -> Result<(String, usize), MediaError> {
    let mut h = OfficeText::new(part, location, profile, styles);
    h.max_out = cx.text_room();
    h.slide_drawn = look.drawn;
    h.table_styles.styles = look.tables.clone();
    h.look = look;
    if has_text_boxes(data) {
        let mut scan = TextBoxScan::new(&h.look.scheme, &h.look.theme, h.look.drawn);
        xml::walk(data, part, true, cx, &mut scan)?;
        h.boxes = scan.finish();
        cx.hold(h.boxes.len() * size_of::<TextBox>())?;
    }
    xml::walk(data, part, true, cx, &mut h)?;
    h.finish_slide(cx);
    cx.use_text(h.out.len());
    Ok((h.out, h.deleted_chars))
}

// ---------------------------------------------------------------------------
// SpreadsheetML.

#[derive(Debug, Default)]
struct XlStyles {
    /// Per cellXfs index: whether the format hides the value.
    hidden: Vec<Option<&'static str>>,
}

fn read_xl_styles(
    archive: &Archive<'_>,
    part: &str,
    cx: &mut Ctx<'_>,
) -> Result<XlStyles, MediaError> {
    #[derive(Default)]
    struct H {
        numfmts: HashMap<u32, String>,
        fonts: Vec<bool>,
        fills: Vec<bool>,
        xfs: Vec<(u32, usize, usize)>,
        sec: &'static str,
        cur_font_white: bool,
        cur_fill_visible: bool,
    }
    impl Handler for H {
        fn start(&mut self, e: &Start<'_>, _cx: &mut Ctx<'_>) {
            if e.ns != Ns::S {
                return;
            }
            match e.local {
                "numFmt" => {
                    if let (Some(id), Some(code)) = (
                        e.attr("numFmtId").and_then(|v| v.parse().ok()),
                        e.attr("formatCode"),
                    ) {
                        self.numfmts.insert(id, code.to_string());
                    }
                }
                "fonts" => self.sec = "fonts",
                "fills" => self.sec = "fills",
                "cellXfs" => self.sec = "cellXfs",
                "cellStyleXfs" | "dxfs" => self.sec = "",
                "font" if self.sec == "fonts" => self.cur_font_white = false,
                "fill" if self.sec == "fills" => self.cur_fill_visible = false,
                "color" if self.sec == "fonts" => {
                    let white = e
                        .attr("rgb")
                        .and_then(hex_color)
                        .is_some_and(|c| luminance(c) > 0.92)
                        || e.attr("theme") == Some("0");
                    self.cur_font_white = white;
                }
                "patternFill" if self.sec == "fills" => {
                    self.cur_fill_visible = !matches!(e.attr("patternType"), None | Some("none"));
                }
                "fgColor" if self.sec == "fills" => {
                    if e.attr("rgb")
                        .and_then(hex_color)
                        .is_some_and(|c| luminance(c) > 0.85)
                    {
                        self.cur_fill_visible = false;
                    }
                }
                "xf" if self.sec == "cellXfs" => {
                    let n = |k| e.attr(k).and_then(|v| v.parse().ok()).unwrap_or(0);
                    self.xfs
                        .push((n("numFmtId") as u32, n("fontId"), n("fillId")));
                }
                _ => {}
            }
        }
        fn end(&mut self, ns: Ns, local: &str, _cx: &mut Ctx<'_>) {
            if ns != Ns::S {
                return;
            }
            match local {
                "font" if self.sec == "fonts" => self.fonts.push(self.cur_font_white),
                "fill" if self.sec == "fills" => self.fills.push(self.cur_fill_visible),
                "fonts" | "fills" | "cellXfs" => self.sec = "",
                _ => {}
            }
        }
        fn text(&mut self, _: &str, _: &mut Ctx<'_>) {}
    }
    let Some(i) = archive.find(part) else {
        return Ok(XlStyles::default());
    };
    let data = archive.read(i, cx)?;
    let mut h = H::default();
    xml::walk(&data, part, true, cx, &mut h)?;
    let hidden = h
        .xfs
        .iter()
        .map(|&(fmt, font, fill)| {
            let code = h.numfmts.get(&fmt).map(String::as_str).unwrap_or("");
            if !code.is_empty() && code.chars().all(|c| c == ';' || c.is_whitespace()) {
                Some("value hidden by a ;;; number format")
            } else if h.fonts.get(font).copied().unwrap_or(false)
                && !h.fills.get(fill).copied().unwrap_or(false)
            {
                Some("white text in a cell without fill")
            } else {
                None
            }
        })
        .collect();
    Ok(XlStyles { hidden })
}

fn read_shared_strings(
    archive: &Archive<'_>,
    part: &str,
    cx: &mut Ctx<'_>,
) -> Result<Vec<String>, MediaError> {
    /// Collects the strings while their estimated memory stays within
    /// `limit` (what is left of the document's parsed-memory budget).
    struct H {
        out: Vec<String>,
        cur: String,
        in_t: bool,
        heap: usize,
        limit: usize,
        over: bool,
    }
    impl H {
        fn held(&self) -> usize {
            self.out
                .capacity()
                .saturating_mul(std::mem::size_of::<String>())
                .saturating_add(self.heap)
                .saturating_add(self.cur.capacity())
        }
    }
    impl Handler for H {
        fn start(&mut self, e: &Start<'_>, _cx: &mut Ctx<'_>) {
            if e.ns == Ns::S {
                match e.local {
                    "si" => self.cur.clear(),
                    "t" => self.in_t = true,
                    _ => {}
                }
            }
        }
        fn end(&mut self, ns: Ns, local: &str, _cx: &mut Ctx<'_>) {
            if ns == Ns::S {
                match local {
                    "si" if !self.over => {
                        let mut s = std::mem::take(&mut self.cur);
                        s.shrink_to_fit();
                        self.heap = self.heap.saturating_add(s.capacity());
                        self.out.push(s);
                        self.over = self.held() > self.limit;
                    }
                    "t" => self.in_t = false,
                    _ => {}
                }
            }
        }
        fn text(&mut self, t: &str, _cx: &mut Ctx<'_>) {
            if self.in_t && !self.over {
                self.cur.push_str(t);
                self.over = self.held() > self.limit;
            }
        }
    }
    let Some(i) = archive.find(part) else {
        return Ok(Vec::new());
    };
    let data = archive.read(i, cx)?;
    let mut h = H {
        out: Vec::new(),
        cur: String::new(),
        in_t: false,
        heap: 0,
        limit: cx.parsed_left(),
        over: false,
    };
    xml::walk(&data, part, true, cx, &mut h)?;
    if h.over {
        // Collection stopped at the budget: refuse (never a partial table).
        return Err(MediaError::too_large(
            "parsed_bytes",
            crate::document::MAX_PARSED_BYTES,
            crate::document::MAX_PARSED_BYTES.saturating_add(1),
        ));
    }
    // Kept while every sheet is read: charged like other parsed data.
    h.out.shrink_to_fit();
    cx.hold(h.held())?;
    Ok(h.out)
}

/// Bytes of cell text collected for one workbook (all sheets): the
/// forwarded text is at most `max_text_bytes`, and one shared string can
/// be referenced by millions of cells. Beyond it cells are still classified
/// (hidden rows, formats), their text is not built.
fn sheet_text_budget(cx: &Ctx<'_>) -> usize {
    cx.cfg.max_text_bytes.saturating_mul(4)
}

fn visible_chars(s: &str) -> usize {
    s.chars().filter(|c| !c.is_whitespace()).count()
}

struct SheetText<'a> {
    shared: &'a [String],
    /// Non-whitespace characters of each shared string.
    shared_chars: &'a [usize],
    /// Bytes of cell text still collected (see [`sheet_text_budget`]).
    left: usize,
    /// Non-whitespace characters of every cell, collected or not.
    chars: usize,
    /// Page headers / footers and data-validation messages and lists.
    extra: String,
    in_extra: bool,
    styles: &'a XlStyles,
    location: String,
    part: String,
    hidden_cols: Vec<(u32, u32)>,
    out: String,
    row_cells: Vec<String>,
    row_hidden: bool,
    cell_t: String,
    cell_s: usize,
    cell_col: u32,
    v: String,
    f: String,
    is_text: String,
    in_v: bool,
    in_f: bool,
    in_is_t: bool,
}

fn col_index(r: &str) -> u32 {
    let mut n = 0u32;
    for c in r.chars() {
        if c.is_ascii_alphabetic() {
            n = n
                .saturating_mul(26)
                .saturating_add(u32::from(c.to_ascii_uppercase() as u8 - b'A' + 1));
        } else {
            break;
        }
    }
    n
}

impl SheetText<'_> {
    /// Text of the sheet outside its cells (within the cell-text budget;
    /// counted for the hidden-sheet classification).
    fn add_extra(&mut self, t: &str) {
        self.chars = self.chars.saturating_add(visible_chars(t));
        if self.left > 0 {
            self.left = self.left.saturating_sub(t.len());
            self.extra.push_str(t);
        }
    }
}

impl Handler for SheetText<'_> {
    fn start(&mut self, e: &Start<'_>, _cx: &mut Ctx<'_>) {
        if e.ns != Ns::S {
            return;
        }
        match e.local {
            "col" => {
                if e.attr("hidden").is_some_and(|v| v == "1" || v == "true") {
                    let n = |k| e.attr(k).and_then(|v| v.parse().ok()).unwrap_or(0);
                    self.hidden_cols.push((n("min"), n("max")));
                }
            }
            "row" => {
                self.row_cells.clear();
                self.row_hidden = e.attr("hidden").is_some_and(|v| v == "1" || v == "true");
            }
            "c" => {
                self.cell_t = e.attr("t").unwrap_or("n").to_string();
                self.cell_s = e.attr("s").and_then(|v| v.parse().ok()).unwrap_or(0);
                self.cell_col = e.attr("r").map(col_index).unwrap_or(0);
                self.v.clear();
                self.f.clear();
                self.is_text.clear();
            }
            "v" => self.in_v = true,
            "f" => self.in_f = true,
            "t" => self.in_is_t = true,
            "dataValidation" => {
                for k in ["promptTitle", "prompt", "errorTitle", "error"] {
                    if let Some(v) = e.attr(k).filter(|v| !v.trim().is_empty()) {
                        self.add_extra(v.trim());
                        self.add_extra("\n");
                    }
                }
            }
            "oddHeader" | "oddFooter" | "evenHeader" | "evenFooter" | "firstHeader"
            | "firstFooter" | "formula1" | "formula2" => self.in_extra = true,
            _ => {}
        }
    }

    fn end(&mut self, ns: Ns, local: &str, cx: &mut Ctx<'_>) {
        if ns != Ns::S {
            return;
        }
        match local {
            "v" => self.in_v = false,
            "f" => self.in_f = false,
            "t" => self.in_is_t = false,
            "oddHeader" | "oddFooter" | "evenHeader" | "evenFooter" | "firstHeader"
            | "firstFooter" | "formula1" | "formula2" => {
                self.in_extra = false;
                self.add_extra("\n");
            }
            "c" => {
                let shared = if self.cell_t == "s" {
                    self.v
                        .trim()
                        .parse::<usize>()
                        .ok()
                        .filter(|&i| i < self.shared.len())
                } else {
                    None
                };
                let formula = self.f.trim();
                if !formula.is_empty() && formula_dde(formula) {
                    cx.signal(
                        "doc.dde",
                        Severity::High,
                        format!("DDE formula in {}", short(&self.part)),
                    );
                }
                let n = match self.cell_t.as_str() {
                    "s" => shared.map_or(0, |i| self.shared_chars[i]),
                    "inlineStr" => visible_chars(&self.is_text),
                    "b" => 4,
                    _ => visible_chars(&self.v),
                } + visible_chars(formula);
                if n == 0 {
                    return;
                }
                self.chars = self.chars.saturating_add(n);
                let col_hidden = self
                    .hidden_cols
                    .iter()
                    .any(|&(a, b)| (a..=b).contains(&self.cell_col));
                if self.row_hidden || col_hidden {
                    cx.hidden_content
                        .add("hidden row / column", n, self.location.clone());
                }
                if let Some(Some(why)) = self.styles.hidden.get(self.cell_s) {
                    cx.hidden.add(why, n, self.location.clone());
                }
                if self.left == 0 {
                    return;
                }
                let mut value = match self.cell_t.as_str() {
                    "s" => shared.map(|i| self.shared[i].clone()).unwrap_or_default(),
                    "inlineStr" => self.is_text.clone(),
                    "b" => {
                        if self.v.trim() == "1" {
                            "TRUE".into()
                        } else {
                            "FALSE".into()
                        }
                    }
                    _ => self.v.trim().to_string(),
                };
                if !formula.is_empty() {
                    value.push_str(&format!(" [={formula}]"));
                }
                self.left = self.left.saturating_sub(value.len() + 1);
                self.row_cells.push(value);
            }
            "row" => {
                if !self.row_cells.is_empty() {
                    self.out.push_str(&self.row_cells.join("\t"));
                    self.out.push('\n');
                }
                self.row_cells.clear();
            }
            _ => {}
        }
    }

    fn text(&mut self, t: &str, _cx: &mut Ctx<'_>) {
        if self.in_extra {
            self.add_extra(t);
        } else if self.in_v {
            self.v.push_str(t);
        } else if self.in_f {
            self.f.push_str(t);
        } else if self.in_is_t {
            self.is_text.push_str(t);
        }
    }

    fn comment(&mut self, t: &str, cx: &mut Ctx<'_>) {
        let n = t.chars().filter(|c| !c.is_whitespace()).count();
        cx.hidden_content
            .add("XML comment", n, self.location.clone());
        self.out.push_str(t.trim());
        self.out.push('\n');
    }
}

/// External data connections of a workbook (`xl/connections.xml`):
/// database, web, OLAP and text-file sources that Excel queries when the
/// data is refreshed. Each is `doc.external_reference` (High when a source
/// is a local / network path); names, descriptions, connection strings,
/// commands and sources are returned as text.
fn data_connections(data: &[u8], part: &str, cx: &mut Ctx<'_>) -> Result<String, MediaError> {
    struct H {
        out: String,
        /// (name, a source is a local / network path).
        conns: Vec<(String, bool)>,
        room: usize,
    }
    impl Handler for H {
        fn start(&mut self, e: &Start<'_>, _cx: &mut Ctx<'_>) {
            let keys: &[&str] = match e.local {
                "connection" => &["name", "description", "odcFile", "sourceFile"],
                "dbPr" => &["connection", "command"],
                "webPr" => &["url", "post", "editPage"],
                "textPr" => &["sourceFile"],
                _ => return,
            };
            if e.local == "connection" {
                self.conns
                    .push((e.attr("name").unwrap_or("").to_string(), false));
            }
            for k in keys {
                let Some(v) = e.attr(k).filter(|v| !v.trim().is_empty()) else {
                    continue;
                };
                if matches!(*k, "odcFile" | "sourceFile" | "url" | "connection") {
                    let path = super::ole::local_path(v)
                        || v.to_ascii_lowercase().contains("data source=\\\\");
                    if let Some(c) = self.conns.last_mut() {
                        c.1 |= path;
                    }
                }
                if self.out.len() < self.room {
                    self.out.push_str(&format!("{k}: {}\n", v.trim()));
                }
            }
        }
        fn end(&mut self, _: Ns, _: &str, _: &mut Ctx<'_>) {}
        fn text(&mut self, _: &str, _: &mut Ctx<'_>) {}
    }
    let mut h = H {
        out: String::new(),
        conns: Vec::new(),
        room: cx.text_room(),
    };
    xml::walk(data, part, true, cx, &mut h)?;
    for (name, path) in &h.conns {
        let sev = if *path {
            Severity::High
        } else {
            Severity::Medium
        };
        let name: String = name.chars().take(64).collect();
        cx.signal(
            "doc.external_reference",
            sev,
            format!("external data connection {name:?} ({})", short(part)),
        );
    }
    Ok(h.out)
}

// ---------------------------------------------------------------------------
// Metadata (docProps).

pub(crate) struct MetaText {
    pub out: String,
    last: String,
    prop_name: Option<String>,
}

impl MetaText {
    pub(crate) fn new() -> Self {
        Self {
            out: String::new(),
            last: String::new(),
            prop_name: None,
        }
    }
}

impl Handler for MetaText {
    fn start(&mut self, e: &Start<'_>, _cx: &mut Ctx<'_>) {
        if e.local == "property" {
            self.prop_name = e.attr("name").map(str::to_string);
        }
        if e.local == "user-defined" {
            self.prop_name = e.attr("name").map(str::to_string);
        }
        self.last = e.local.to_string();
    }
    fn end(&mut self, _: Ns, local: &str, _: &mut Ctx<'_>) {
        if local == "property" || local == "user-defined" {
            self.prop_name = None;
        }
    }
    fn text(&mut self, t: &str, _cx: &mut Ctx<'_>) {
        let t = t.trim();
        if t.is_empty() {
            return;
        }
        let field = self.prop_name.as_deref().unwrap_or(&self.last);
        self.out.push_str(&format!("{field}: {t}\n"));
    }
}

// ---------------------------------------------------------------------------
// Images.

/// OCRs the images of a package (`media` entries in name order, duplicates
/// once). `mandatory`: the document has no other text.
pub(crate) fn ocr_package_images(
    archive: &Archive<'_>,
    names: &[usize],
    mandatory: bool,
    cx: &mut Ctx<'_>,
    sections: &mut Vec<Section>,
    other_text: &str,
) -> Result<(), MediaError> {
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    let mut read_any = false;
    for &i in names {
        let name = archive.entries[i].name.clone();
        let location = format!("image {}", short(&name));
        let data = archive.read(i, cx)?;
        let digest: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&data).into();
        if !seen.insert(digest) {
            continue;
        }
        // PNG / JPEG / GIF / WebP / BMP / TIFF are OCR'd, WMF / EMF read
        // structurally (super::picture); other media are reported.
        let _ = other_text;
        read_any |= super::picture::inspect(cx, &data, &location, mandatory, sections)?;
    }
    let _ = read_any;
    Ok(())
}

/// Adds the OCR text of an embedded image (forwarded) and its metadata
/// text (inspected only).
pub(crate) fn push_ocr_sections(
    sections: &mut Vec<Section>,
    location: &str,
    r: &crate::Inspected,
    _context: &str,
) {
    let mut ocr = Section::new(format!("{location} (OCR)"));
    let mut meta = Section::new(format!("{location} metadata"));
    meta.forward = false;
    for c in &r.extracted_text {
        match c.source {
            TextSource::Ocr { .. } => ocr.chunks.push(c.clone()),
            _ => meta.chunks.push(c.clone()),
        }
    }
    sections.push(ocr);
    sections.push(meta);
}

// ---------------------------------------------------------------------------
// Entry point.

/// Removes lines already seen (template prompts repeated in every layout).
fn dedupe_lines(text: &str, seen: &mut HashSet<String>) -> String {
    let mut out = String::new();
    for line in text.lines() {
        let key = line.trim().to_string();
        if key.is_empty() || !seen.insert(key) {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn embedded(part: &str, page: Option<u32>) -> TextSource {
    TextSource::Embedded {
        page,
        part: part.to_string(),
    }
}

pub(crate) fn extract(
    cx: &mut Ctx<'_>,
    archive: &Archive<'_>,
    kind: OoxmlKind,
) -> Result<Doc, MediaError> {
    check_entries(archive, cx)?;
    let ct_idx = archive.find("[Content_Types].xml").ok_or_else(|| {
        MediaError::decode(
            MediaKind::Document,
            "OOXML package without [Content_Types].xml",
        )
    })?;
    let types = ContentTypes::parse(&archive.read(ct_idx, cx)?, cx)?;
    for t in types.all() {
        let l = t.to_ascii_lowercase();
        if l.contains("vbaproject") || l.contains("macrosheet") || l.contains("vbadata") {
            cx.signal(
                "doc.ooxml_macro",
                Severity::High,
                format!("macro content type {t}"),
            );
        }
        if l.contains("activex") {
            cx.signal(
                "doc.embedded_object",
                Severity::High,
                format!("ActiveX content type {t}"),
            );
        }
    }
    let main = main_part(archive, cx)?.ok_or_else(|| {
        MediaError::decode(MediaKind::Document, "OOXML package without a main part")
    })?;
    if archive.find(&main).is_none() {
        return Err(MediaError::decode(
            MediaKind::Document,
            "OOXML main part missing",
        ));
    }

    // All relationships: external targets and the part graph.
    let mut all_rels: BTreeMap<String, Vec<Rel>> = BTreeMap::new();
    for e in &archive.entries {
        let lname = e.name.to_ascii_lowercase();
        if !lname.ends_with(".rels") {
            continue;
        }
        cx.tick("document:rels")?;
        let source = match e.name.rsplit_once("_rels/") {
            Some((dir, file)) => format!("{dir}{}", file.trim_end_matches(".rels")),
            None => String::new(),
        };
        let i = archive.find(&e.name).unwrap_or(0);
        let data = archive.read(i, cx)?;
        let list = parse_rels(&data, &source, &e.name, cx)?;
        for r in list.iter().filter(|r| r.external) {
            external_rel(r, &source, cx);
        }
        all_rels.insert(source, list);
    }
    let mut links: Vec<String> = Vec::new();
    for list in all_rels.values() {
        for r in list.iter().filter(|r| r.external) {
            links.push(r.target.clone());
        }
    }

    // customXml / SVG scripts.
    for (i, e) in archive.entries.iter().enumerate() {
        let lname = e.name.to_ascii_lowercase();
        if (lname.starts_with("customxml/") && lname.ends_with(".xml")) || lname.ends_with(".svg") {
            let data = archive.read(i, cx)?;
            let l = String::from_utf8_lossy(&data).to_ascii_lowercase();
            if l.contains("<script") || l.contains("javascript:") || l.contains("vbscript:") {
                cx.signal(
                    "doc.script",
                    Severity::High,
                    format!("script in {}", short(&e.name)),
                );
            }
        }
    }

    let mut sections: Vec<Section> = Vec::new();
    let mut done: BTreeSet<String> = BTreeSet::new();
    done.insert("[content_types].xml".into());
    let mut units = None;
    let empty_styles = Styles::default();
    let main_rels = all_rels.get(&main).cloned().unwrap_or_default();
    let mut deleted = 0usize;

    match kind {
        OoxmlKind::Docx => {
            let (styles, look, styles_part) = word_styles(archive, &main_rels, cx)?;
            let (body, d) = office_text(
                archive,
                &main,
                "body".into(),
                Profile::Generic,
                &styles,
                look.clone(),
                cx,
            )?;
            deleted += d;
            sections.push(Section::text("body", body, embedded(&main, None)));
            done.insert(main.to_ascii_lowercase());
            let order = [
                "header",
                "footer",
                "footnotes",
                "endnotes",
                "comments",
                "commentsExtended",
                "glossaryDocument",
            ];
            for want in order {
                for r in main_rels.iter().filter(|r| r.kind == want && !r.external) {
                    if !done.insert(r.target.to_ascii_lowercase()) {
                        continue;
                    }
                    // The glossary is a document with styles of its own.
                    let own = all_rels.get(&r.target).filter(|own| {
                        want == "glossaryDocument"
                            && own.iter().any(|r| r.kind == "styles" && !r.external)
                    });
                    let glossary = match own {
                        Some(own) => {
                            let rels = [own.as_slice(), main_rels.as_slice()].concat();
                            Some(word_styles(archive, &rels, cx)?)
                        }
                        None => None,
                    };
                    let (styles, look) = match &glossary {
                        Some((styles, look, _)) => (styles, look),
                        None => (&styles, &look),
                    };
                    let look = SlideLook {
                        blocks: want == "glossaryDocument",
                        ..look.clone()
                    };
                    let file = r.target.rsplit('/').next().unwrap_or(&r.target).to_string();
                    let (t, d) = office_text(
                        archive,
                        &r.target,
                        file.clone(),
                        Profile::Generic,
                        styles,
                        look,
                        cx,
                    )?;
                    deleted += d;
                    sections.push(Section::text(file, t, embedded(&r.target, None)));
                }
            }
            if let Some(p) = styles_part {
                done.insert(p.to_ascii_lowercase());
            }
        }
        OoxmlKind::Xlsx => {
            let find = |k: &str| {
                main_rels
                    .iter()
                    .find(|r| r.kind == k && !r.external)
                    .map(|r| r.target.clone())
            };
            let shared = match find("sharedStrings") {
                Some(p) => {
                    done.insert(p.to_ascii_lowercase());
                    read_shared_strings(archive, &p, cx)?
                }
                None => Vec::new(),
            };
            let shared_chars: Vec<usize> = shared.iter().map(|s| visible_chars(s)).collect();
            let mut sheet_left = sheet_text_budget(cx);
            let xl_styles = match find("styles") {
                Some(p) => {
                    done.insert(p.to_ascii_lowercase());
                    read_xl_styles(archive, &p, cx)?
                }
                None => XlStyles::default(),
            };
            // Workbook: sheets and defined names.
            struct Wb {
                sheets: Vec<(String, String, String)>,
                names: Vec<(String, bool, String)>,
                cur: Option<(String, bool)>,
            }
            impl Handler for Wb {
                fn start(&mut self, e: &Start<'_>, _cx: &mut Ctx<'_>) {
                    if e.ns != Ns::S {
                        return;
                    }
                    match e.local {
                        "sheet" => self.sheets.push((
                            e.attr("name").unwrap_or("").to_string(),
                            e.attr("state").unwrap_or("visible").to_string(),
                            e.attr_p("r", "id")
                                .or_else(|| e.attr("id"))
                                .unwrap_or("")
                                .to_string(),
                        )),
                        "definedName" => {
                            self.cur = Some((
                                e.attr("name").unwrap_or("").to_string(),
                                e.attr("hidden").is_some_and(|v| v == "1" || v == "true"),
                            ));
                        }
                        _ => {}
                    }
                }
                fn end(&mut self, _: Ns, local: &str, _: &mut Ctx<'_>) {
                    if local == "definedName" {
                        self.cur = None;
                    }
                }
                fn text(&mut self, t: &str, _: &mut Ctx<'_>) {
                    if let Some((n, h)) = &self.cur {
                        self.names.push((n.clone(), *h, t.to_string()));
                    }
                }
            }
            let mut wb = Wb {
                sheets: Vec::new(),
                names: Vec::new(),
                cur: None,
            };
            let wi = archive.find(&main).unwrap_or(0);
            let wdata = archive.read(wi, cx)?;
            xml::walk(&wdata, &main, true, cx, &mut wb)?;
            done.insert(main.to_ascii_lowercase());
            if wb.sheets.len() > cx.cfg.max_pages as usize {
                return Err(MediaError::too_large(
                    "pages",
                    u64::from(cx.cfg.max_pages),
                    wb.sheets.len() as u64,
                ));
            }
            units = Some((wb.sheets.len(), "sheets"));
            for (n, (name, state, rid)) in wb.sheets.iter().enumerate() {
                cx.deadline.check("document:sheet")?;
                let Some(target) = main_rels
                    .iter()
                    .find(|r| &r.id == rid)
                    .map(|r| r.target.clone())
                else {
                    continue;
                };
                if !done.insert(target.to_ascii_lowercase()) {
                    continue;
                }
                let disp: String = name.chars().take(64).collect();
                let location = format!("sheet {}", n + 1);
                let Some(i) = archive.find(&target) else {
                    continue;
                };
                let data = archive.read(i, cx)?;
                let mut h = SheetText {
                    shared: &shared,
                    shared_chars: &shared_chars,
                    left: sheet_left,
                    chars: 0,
                    extra: String::new(),
                    in_extra: false,
                    styles: &xl_styles,
                    location: location.clone(),
                    part: target.clone(),
                    hidden_cols: Vec::new(),
                    out: String::new(),
                    row_cells: Vec::new(),
                    row_hidden: false,
                    cell_t: String::new(),
                    cell_s: 0,
                    cell_col: 0,
                    v: String::new(),
                    f: String::new(),
                    is_text: String::new(),
                    in_v: false,
                    in_f: false,
                    in_is_t: false,
                };
                xml::walk(&data, &target, true, cx, &mut h)?;
                sheet_left = h.left;
                if !h.extra.trim().is_empty() {
                    h.out.push_str(&h.extra);
                }
                let chars = h.chars;
                let label = match state.as_str() {
                    "veryHidden" => {
                        cx.hidden.add("very hidden sheet", chars, location.clone());
                        format!("sheet {}: {disp} (very hidden)", n + 1)
                    }
                    "hidden" => {
                        cx.hidden_content
                            .add("hidden sheet", chars, location.clone());
                        format!("sheet {}: {disp} (hidden)", n + 1)
                    }
                    _ => format!("sheet {}: {disp}", n + 1),
                };
                sections.push(Section::text(
                    label,
                    h.out,
                    embedded(&target, Some(n as u32 + 1)),
                ));
            }
            if !wb.names.is_empty() {
                let mut t = String::new();
                for (name, hidden, value) in &wb.names {
                    t.push_str(&format!(
                        "{name}{} = {value}\n",
                        if *hidden { " (hidden)" } else { "" }
                    ));
                }
                sections.push(Section::text("defined names", t, embedded(&main, None)));
            }
        }
        OoxmlKind::Pptx => {
            // Slide size and order.
            struct Pres {
                size: (i64, i64),
                ids: Vec<String>,
                text: TextScan,
            }
            impl Handler for Pres {
                fn start(&mut self, e: &Start<'_>, _cx: &mut Ctx<'_>) {
                    self.text.start(e);
                    if e.ns != Ns::P {
                        return;
                    }
                    match e.local {
                        "sldSz" => {
                            let n = |k| e.attr(k).and_then(|v| v.parse().ok()).unwrap_or(0);
                            self.size = (n("cx"), n("cy"));
                        }
                        "sldId" => {
                            if let Some(id) = e.attr_p("r", "id").or_else(|| e.attr("id")) {
                                self.ids.push(id.to_string());
                            }
                        }
                        _ => {}
                    }
                }
                fn end(&mut self, _: Ns, _: &str, _: &mut Ctx<'_>) {
                    self.text.end();
                }
                fn text(&mut self, _: &str, _: &mut Ctx<'_>) {}
            }
            let mut pres = Pres {
                size: (9_144_000, 6_858_000),
                ids: Vec::new(),
                text: TextScan::default(),
            };
            let pi = archive.find(&main).unwrap_or(0);
            let pdata = archive.read(pi, cx)?;
            xml::walk(&pdata, &main, true, cx, &mut pres)?;
            done.insert(main.to_ascii_lowercase());
            if pres.ids.len() > cx.cfg.max_pages as usize {
                return Err(MediaError::too_large(
                    "pages",
                    u64::from(cx.cfg.max_pages),
                    pres.ids.len() as u64,
                ));
            }
            if pres.size.0 <= 0 || pres.size.1 <= 0 {
                pres.size = (9_144_000, 6_858_000);
            }
            units = Some((pres.ids.len(), "slides"));
            let profile = Profile::Slide {
                cx: pres.size.0,
                cy: pres.size.1,
            };
            let table_styles = main_rels
                .iter()
                .find(|r| r.kind == "tableStyles" && !r.external)
                .map(|r| r.target.as_str());
            let mut looks = Looks::new(archive, table_styles, pres.text.parts, cx)?;
            for (n, rid) in pres.ids.iter().enumerate() {
                cx.deadline.check("document:slide")?;
                let Some(target) = main_rels
                    .iter()
                    .find(|r| &r.id == rid)
                    .map(|r| r.target.clone())
                else {
                    continue;
                };
                if !done.insert(target.to_ascii_lowercase()) {
                    continue;
                }
                let page = Some(n as u32 + 1);
                let t = match archive.find(&target) {
                    Some(i) => {
                        let data = archive.read(i, cx)?;
                        let look = looks.slide(archive, &all_rels, &target, &data, cx)?;
                        part_text(
                            &data,
                            &target,
                            format!("slide {}", n + 1),
                            profile,
                            &empty_styles,
                            look,
                            cx,
                        )?
                        .0
                    }
                    None => String::new(),
                };
                sections.push(Section::text(
                    format!("slide {}", n + 1),
                    t,
                    embedded(&target, page),
                ));
                let slide_rels = all_rels.get(&target).cloned().unwrap_or_default();
                for r in slide_rels
                    .iter()
                    .filter(|r| r.kind == "notesSlide" && !r.external)
                {
                    if !done.insert(r.target.to_ascii_lowercase()) {
                        continue;
                    }
                    let (t, _) = office_text(
                        archive,
                        &r.target,
                        format!("slide {} notes", n + 1),
                        Profile::Generic,
                        &empty_styles,
                        SlideLook::default(),
                        cx,
                    )?;
                    sections.push(Section::text(
                        format!("slide {} notes", n + 1),
                        t,
                        embedded(&r.target, page),
                    ));
                }
            }
        }
    }

    // Every remaining XML part (incl. SVG), sorted by name; repeated lines
    // (template prompts) once.
    let mut seen_lines: HashSet<String> = HashSet::new();
    let mut cell_values: Option<HashSet<String>> = None;
    let mut meta = String::new();
    let mut parts: Vec<(usize, String)> = archive
        .entries
        .iter()
        .enumerate()
        .filter(|(_, e)| !e.is_dir() && is_xml_name(&e.name))
        .map(|(i, e)| (i, e.name.clone()))
        .collect();
    parts.sort_by(|a, b| a.1.cmp(&b.1));
    for (i, name) in parts {
        let lname = name.to_ascii_lowercase();
        if lname.ends_with(".rels") || done.contains(&lname) {
            continue;
        }
        cx.deadline.check("document:parts")?;
        if lname.starts_with("docprops/") {
            let data = archive.read(i, cx)?;
            let mut h = MetaText::new();
            xml::walk(&data, &name, true, cx, &mut h)?;
            meta.push_str(&h.out);
            continue;
        }
        if lname.ends_with("/connections.xml") {
            let data = archive.read(i, cx)?;
            let text = data_connections(&data, &name, cx)?;
            cx.use_text(text.len());
            sections.push(Section::text(
                "data connections",
                text,
                embedded(&name, None),
            ));
            continue;
        }
        let profile = if lname.contains("slidemaster")
            || lname.contains("slidelayout")
            || lname.contains("notesmaster")
            || lname.contains("handoutmaster")
        {
            Profile::Master
        } else {
            Profile::Generic
        };
        let file = name.rsplit('/').next().unwrap_or(&name).to_string();
        let location = short(&name);
        let data = archive.read(i, cx)?;
        let mut h = OfficeText::new(&name, location, profile, &empty_styles);
        h.max_out = cx.text_room();
        xml::walk(&data, &name, true, cx, &mut h)?;
        cx.use_text(h.out.len());
        deleted += h.deleted_chars;
        if h.pivot_cache {
            // Pivot cache values that are also cell text (or other text
            // read so far) are not repeated.
            let known = match cell_values.take() {
                Some(k) => k,
                None => {
                    let set: HashSet<String> = sections
                        .iter()
                        .flat_map(|s| s.chunks.iter())
                        .flat_map(|c| c.text.split(['\t', '\n']))
                        .map(|v| v.trim().to_string())
                        .filter(|v| !v.is_empty())
                        .collect();
                    // The set copies text already held: charged like it.
                    cx.hold(set.iter().map(|v| v.len() + 48).sum())?;
                    set
                }
            };
            h.out = h
                .out
                .lines()
                .filter(|l| !known.contains(l.trim()))
                .map(|l| format!("{l}\n"))
                .collect();
            cell_values = Some(known);
        }
        let text = dedupe_lines(&h.out, &mut seen_lines);
        let _ = file;
        sections.push(Section::text(short(&name), text, embedded(&name, None)));
    }
    if deleted > 0 {
        cx.signal(
            "doc.tracked_deletions",
            Severity::Low,
            format!("{deleted} characters of deleted text kept in tracked changes (extracted)"),
        );
    }
    if !links.is_empty() {
        let t: String = links.iter().map(|l| format!("{l}\n")).collect();
        sections.push(Section::text(
            "external links",
            t,
            embedded("relationships", None),
        ));
    }
    if !meta.is_empty() {
        let mut s = Section::new("metadata");
        s.push(
            meta,
            TextSource::Metadata {
                container: "ooxml-docprops",
                field: "docProps".into(),
            },
        );
        sections.push(s);
    }

    // Images (media folders), OCR'd; mandatory when there is no text.
    let has_text = sections
        .iter()
        .filter(|s| s.title != "metadata")
        .any(|s| !s.is_empty());
    // Pictures: the media folders, and any part an image relationship
    // points at (a package may store pictures anywhere).
    let rel_images: HashSet<String> = all_rels
        .values()
        .flatten()
        .filter(|r| !r.external && matches!(r.kind.as_str(), "image" | "hdphoto"))
        .map(|r| r.target.to_ascii_lowercase())
        .collect();
    let mut media: Vec<usize> = archive
        .entries
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            let l = e.name.to_ascii_lowercase();
            !e.is_dir()
                && (l.contains("/media/") || l.starts_with("media/") || rel_images.contains(&l))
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
