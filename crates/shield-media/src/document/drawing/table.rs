//! Cell fills of DrawingML tables: a cell's own fill, or the part of the
//! presentation's table style (`ppt/tableStyles.xml`) that applies to it.
//!
//! Properties of a cell follow its text in the file, and whether a row is
//! the last one shows only at the end of the table: the text of a row is
//! kept by colour until the next row starts.

use std::collections::HashMap;
use std::rc::Rc;

use super::{style_index, Fill, FillReader, FillSpec, Ink, Scheme, Theme};
use crate::document::xml::{Handler, Ns, Start};
use crate::document::Ctx;

/// Table styles read (Office has 74 and writes those a file uses).
const MAX_TABLE_STYLES: usize = 1024;
/// Longest style id compared (a GUID in braces has 38 characters).
const MAX_ID: usize = 64;

/// Parts of a table style, as indices of [`PARTS`].
#[derive(Debug, Clone, Copy)]
pub(super) enum Part {
    Whole,
    Band1H,
    Band2H,
    Band1V,
    Band2V,
    FirstCol,
    LastCol,
    FirstRow,
    LastRow,
    Nw,
    Ne,
    Sw,
    Se,
}

const PARTS: [&str; 13] = [
    "wholeTbl", "band1H", "band2H", "band1V", "band2V", "firstCol", "lastCol", "firstRow",
    "lastRow", "nwCell", "neCell", "swCell", "seCell",
];

/// Fills of the parts of a table style (`None`: the part has none).
pub(super) type PartFills = [Option<Fill>; PARTS.len()];

/// The fill of a part: the fill itself, or the colour given to a theme
/// style.
#[derive(Debug)]
struct PartFill {
    style: Option<u32>,
    fill: FillSpec,
}

#[derive(Debug, Default)]
struct TableStyle {
    parts: [Option<PartFill>; PARTS.len()],
    /// Colours of the text of the parts.
    text: [Option<FillSpec>; PARTS.len()],
    /// What the style draws under the whole table.
    background: Option<PartFill>,
}

/// The table styles of a presentation, by id (`None`: an id used twice).
#[derive(Debug, Default)]
pub(in crate::document) struct TableStyles(HashMap<String, Option<TableStyle>>);

impl TableStyles {
    /// Estimated bytes held.
    pub(in crate::document) fn held(&self) -> usize {
        self.0
            .values()
            .map(|s| {
                let parts = s.iter().flat_map(|s| s.parts.iter().chain([&s.background]));
                let text = s.iter().flat_map(|s| s.text.iter().flatten());
                128 + size_of::<TableStyle>()
                    + parts.flatten().map(|p| p.fill.held()).sum::<usize>()
                    + text.map(FillSpec::held).sum::<usize>()
            })
            .sum()
    }
}

/// Reads `ppt/tableStyles.xml`.
#[derive(Debug, Default)]
pub(in crate::document) struct TableStyleScan {
    pub styles: TableStyles,
    style: Option<(String, TableStyle)>,
    in_background: bool,
    part: Option<usize>,
    in_fill: bool,
    /// In `a:tcTxStyle`, and in its `a:fontRef`.
    in_text: bool,
    in_font: bool,
    /// Theme style being read.
    style_ref: Option<u32>,
    reader: Option<FillReader>,
}

impl TableStyleScan {
    fn set(&mut self, f: PartFill) {
        let Some((_, s)) = &mut self.style else {
            return;
        };
        let slot = match self.part {
            _ if self.in_background => Some(&mut s.background),
            Some(part) => s.parts.get_mut(part),
            None => None,
        };
        if let Some(slot) = slot {
            // A part given twice is not certain.
            *slot = Some(match slot {
                None => f,
                Some(_) => PartFill {
                    style: None,
                    fill: FillSpec::Other,
                },
            });
        }
    }

    fn open(&mut self, e: &Start<'_>) {
        if let Some(r) = &mut self.reader {
            r.start(e);
            return;
        }
        if e.ns != Ns::A {
            return;
        }
        match e.local {
            "tblStyle" => {
                self.style = e
                    .attr("styleId")
                    .and_then(style_id)
                    .map(|id| (id, TableStyle::default()));
            }
            "tblBg" => self.in_background = true,
            "fill" if self.part.is_some() || self.in_background => self.in_fill = true,
            "tcTxStyle" if self.part.is_some() => self.in_text = true,
            "fontRef" | "font" if self.in_text => self.in_font = true,
            _ if self.in_text => self.reader = FillReader::open(e),
            "fillRef" if self.part.is_some() || self.in_background => {
                self.style_ref = Some(e.attr("idx").map_or(u32::MAX, style_index));
            }
            _ if self.in_fill || self.style_ref.is_some() => self.reader = FillReader::open(e),
            l => {
                if let Some(i) = PARTS.iter().position(|p| *p == l) {
                    self.part = Some(i);
                }
            }
        }
    }

    fn close(&mut self, ns: Ns, local: &str) {
        if let Some(r) = &mut self.reader {
            if r.end() {
                let fill = self.reader.take().and_then(FillReader::finish);
                if self.in_text {
                    // Its own colour goes before that of the font.
                    if let (Some((_, s)), Some(part), Some(fill)) =
                        (&mut self.style, self.part, fill)
                    {
                        let known = &mut s.text[part];
                        if !self.in_font || known.is_none() {
                            *known = Some(fill.bounded());
                        }
                    }
                    return;
                }
                let style = self.style_ref.take();
                self.set(PartFill {
                    style,
                    fill: fill.map_or(FillSpec::Other, FillSpec::bounded),
                });
            }
            return;
        }
        if ns != Ns::A {
            return;
        }
        match local {
            "tblStyle" => {
                if let Some((id, s)) = self.style.take() {
                    let styles = &mut self.styles.0;
                    if let Some(known) = styles.get_mut(&id) {
                        *known = None;
                    } else if styles.len() < MAX_TABLE_STYLES {
                        styles.insert(id, Some(s));
                    }
                }
            }
            "tblBg" => self.in_background = false,
            "fill" => self.in_fill = false,
            "tcTxStyle" => self.in_text = false,
            "fontRef" | "font" => self.in_font = false,
            // A theme style without a colour.
            "fillRef" => {
                if let Some(i) = self.style_ref.take() {
                    self.set(PartFill {
                        style: Some(i),
                        fill: FillSpec::Other,
                    });
                }
            }
            l if self.part.is_some_and(|p| PARTS[p] == l) => self.part = None,
            _ => {}
        }
    }
}

impl Handler for TableStyleScan {
    fn start(&mut self, e: &Start<'_>, _cx: &mut Ctx<'_>) {
        self.open(e);
    }

    fn end(&mut self, ns: Ns, local: &str, _cx: &mut Ctx<'_>) {
        self.close(ns, local);
    }

    fn text(&mut self, _: &str, _: &mut Ctx<'_>) {}
}

/// A style id as compared: without case or surrounding space.
fn style_id(v: &str) -> Option<String> {
    let v = v.trim();
    (!v.is_empty() && v.len() <= MAX_ID).then(|| v.to_ascii_uppercase())
}

/// A table style with the colours of one slide.
#[derive(Debug)]
struct Resolved {
    parts: PartFills,
    text: PartFills,
    background: Fill,
}

impl TableStyle {
    fn resolve(&self, theme: &Theme, scheme: &Scheme) -> Resolved {
        let fill = |p: &PartFill| {
            let f = p.fill.resolve(scheme, Fill::Unknown);
            match p.style {
                Some(i) => theme.style_fill(i, f, scheme),
                None => f,
            }
        };
        let text = |t: &FillSpec| t.resolve(scheme, Fill::Unknown);
        Resolved {
            parts: self.parts.each_ref().map(|p| p.as_ref().map(fill)),
            text: self.text.each_ref().map(|t| t.as_ref().map(text)),
            background: self.background.as_ref().map_or(Fill::Clear, fill),
        }
    }
}

/// The table styles as one slide uses them: each is resolved once.
#[derive(Debug, Default)]
pub(in crate::document) struct SlideStyles {
    pub styles: Rc<TableStyles>,
    resolved: HashMap<String, Rc<Resolved>>,
}

impl SlideStyles {
    fn get(&mut self, id: &str, theme: &Theme, scheme: &Scheme) -> Option<Rc<Resolved>> {
        if let Some(r) = self.resolved.get(id) {
            return Some(r.clone());
        }
        let style = self.styles.0.get(id)?.as_ref()?;
        let r = Rc::new(style.resolve(theme, scheme));
        self.resolved.insert(id.to_string(), r.clone());
        Some(r)
    }
}

/// The parts of the style a table uses (attributes of `a:tblPr`).
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct Flags {
    pub first_row: bool,
    pub last_row: bool,
    pub first_col: bool,
    pub last_col: bool,
    pub band_row: bool,
    pub band_col: bool,
    pub rtl: bool,
}

/// What the part of a style a cell belongs to depends on.
#[derive(Debug, Clone, Copy)]
pub(super) struct Grid {
    pub flags: Flags,
    pub cols: usize,
    /// Rows and columns per band.
    pub band: (usize, usize),
}

impl Default for Grid {
    fn default() -> Self {
        Self {
            flags: Flags::default(),
            cols: 0,
            band: (1, 1),
        }
    }
}

/// The place of a cell.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct Spot {
    pub row: usize,
    pub col: usize,
    /// The cell covers more than one column / row.
    pub wide: bool,
    pub tall: bool,
}

#[derive(Debug)]
struct Cell {
    at: Spot,
    /// Covered by a cell merged over it: not shown.
    merged: bool,
    own: Option<Fill>,
    /// Characters of text by their look, and whether the table style may
    /// give it another colour.
    text: HashMap<(Ink, bool), usize>,
}

/// Characters of text found to have the colour under them.
#[derive(Debug, Default, Clone, Copy)]
pub(in crate::document) struct Found {
    /// Coloured like the cell.
    pub in_cell: usize,
    /// The same, but with a shadow or glow.
    pub haloed: usize,
    /// In a cell without a fill or with a translucent one, coloured like
    /// what is seen of the slide background.
    pub on_slide: usize,
}

/// A table of a slide while it is read.
#[derive(Debug, Default)]
pub(in crate::document) struct Table {
    grid: Grid,
    /// Text of `a:tableStyleId`.
    style: String,
    /// A fill of the table (in `a:tblPr`), under its cells.
    fill: Option<Fill>,
    /// The style written in the table itself: while it is read, as read,
    /// and with the colours of the slide.
    reading: Option<Box<TableStyleScan>>,
    written: Option<TableStyle>,
    own: Option<Rc<Resolved>>,
    rows: usize,
    next_col: usize,
    cell: Option<Cell>,
    /// Cells with text of the row read last.
    row: Vec<Cell>,
}

impl Table {
    /// An element start of DrawingML inside the table.
    pub(in crate::document) fn start(&mut self, e: &Start<'_>) {
        if let Some(r) = &mut self.reading {
            r.open(e);
            return;
        }
        let on = |k: &str| matches!(e.attr(k).map(str::trim), Some("1" | "true" | "on"));
        match e.local {
            "tblPr" => {
                self.grid.flags = Flags {
                    first_row: on("firstRow"),
                    last_row: on("lastRow"),
                    first_col: on("firstCol"),
                    last_col: on("lastCol"),
                    band_row: on("bandRow"),
                    band_col: on("bandCol"),
                    rtl: on("rtl"),
                };
            }
            "tableStyle" => {
                self.reading = Some(Box::new(TableStyleScan {
                    style: Some((String::new(), TableStyle::default())),
                    ..TableStyleScan::default()
                }));
            }
            "gridCol" => self.grid.cols += 1,
            "tr" => {
                self.rows += 1;
                self.next_col = 0;
            }
            "tc" => {
                let spans = |k: &str| e.attr(k).is_some_and(|v| v.trim() != "1");
                self.cell = Some(Cell {
                    at: Spot {
                        row: self.rows.saturating_sub(1),
                        col: self.next_col,
                        wide: spans("gridSpan"),
                        tall: spans("rowSpan"),
                    },
                    merged: on("hMerge") || on("vMerge"),
                    own: None,
                    text: HashMap::new(),
                });
                self.next_col += 1;
            }
            _ => {}
        }
    }

    /// An element end of DrawingML inside the table.
    pub(in crate::document) fn end(&mut self, local: &str) {
        if local == "tableStyle" {
            let read = self.reading.take().and_then(|r| r.style);
            self.written = read.map(|(_, s)| s);
        } else if let Some(r) = &mut self.reading {
            r.close(Ns::A, local);
        }
    }

    /// End of a cell.
    pub(in crate::document) fn end_cell(&mut self) {
        self.row
            .extend(self.cell.take().filter(|c| !c.text.is_empty()));
    }

    /// Text of `a:tableStyleId`.
    pub(in crate::document) fn style_text(&mut self, t: &str) {
        // One character too many names no style.
        let left = (MAX_ID + 1).saturating_sub(self.style.len());
        self.style.extend(t.trim().chars().take(left));
    }

    /// Whether the current cell is merged away (its text is not shown).
    pub(in crate::document) fn merged_away(&self) -> bool {
        self.cell.as_ref().is_some_and(|c| c.merged)
    }

    /// `n` characters of text drawn with `ink`, whose colour is the
    /// default one if `styled`: that of the table style goes before it.
    pub(in crate::document) fn text(&mut self, ink: Ink, styled: bool, n: usize) {
        if let Some(c) = &mut self.cell {
            *c.text.entry((ink, styled)).or_default() += n;
        }
    }

    pub(in crate::document) fn cell_fill(&mut self, f: Fill) {
        if let Some(c) = &mut self.cell {
            c.own = Some(f);
        }
    }

    pub(in crate::document) fn table_fill(&mut self, f: Fill) {
        self.fill = Some(f);
    }

    /// Judges the row read last (`last`: no other follows).
    pub(in crate::document) fn finish_row(
        &mut self,
        last: bool,
        styles: &mut SlideStyles,
        theme: &Theme,
        scheme: &Scheme,
        slide_bg: Option<Fill>,
    ) -> Found {
        let mut found = Found::default();
        if self.row.is_empty() {
            return found;
        }
        if let Some(s) = self.written.take() {
            self.own = Some(Rc::new(s.resolve(theme, scheme)));
        }
        let named = !self.style.is_empty() || self.own.is_some();
        let style = match (style_id(&self.style), &self.own) {
            (Some(id), None) => styles.get(&id, theme, scheme),
            (None, own) => own.clone(),
            // Only one of them can be meant.
            (Some(_), Some(_)) => None,
        };
        // Under a cell without a fill: what the table or its style draws
        // there, then the slide.
        let table = self.fill.unwrap_or(match &style {
            Some(s) => s.background,
            None if named => Fill::Unknown,
            None => Fill::Clear,
        });
        let see_through = |f: Fill| matches!(f, Fill::Clear | Fill::Veil(..));
        let below = table.over(slide_bg.unwrap_or(Fill::Unknown));
        for c in std::mem::take(&mut self.row) {
            let under = match (c.own, &style) {
                (Some(f), _) => f,
                (None, Some(s)) => part_fill(&self.grid, c.at, last, &s.parts),
                (None, None) => Fill::Unknown,
            };
            let on_slide = see_through(under) && see_through(table);
            let under = under.over(below);
            let text = match &style {
                Some(s) => part_fill(&self.grid, c.at, last, &s.text),
                None if named => Fill::Unknown,
                None => Fill::Clear,
            };
            for ((mut ink, styled), n) in c.text {
                if styled && text != Fill::Clear {
                    ink.fill = text;
                }
                if ink.vanishes_on(under) {
                    if ink.haloed(under) {
                        found.haloed += n;
                    } else if on_slide {
                        found.on_slide += n;
                    } else {
                        found.in_cell += n;
                    }
                }
            }
        }
        found
    }
}

/// The fill the style gives a cell. Corners come before the first /
/// last row and column, these before bands, and the whole table is
/// last. Where two parts of equal rank disagree, or a merged cell may
/// belong to more than one, it is unknown.
pub(super) fn part_fill(grid: &Grid, c: Spot, last: bool, parts: &PartFills) -> Fill {
    let f = grid.flags;
    let part = |p: Part| parts[p as usize];
    if (f.rtl && (f.first_col || f.last_col || f.band_col))
        || (c.wide && (f.last_col || f.band_col))
        || (c.tall && f.last_row)
        || (f.last_col && grid.cols == 0)
    {
        return Fill::Unknown;
    }
    let (top, bottom) = (f.first_row && c.row == 0, f.last_row && last);
    let (left, right) = (
        f.first_col && c.col == 0,
        f.last_col && c.col + 1 == grid.cols,
    );
    // `None`: no part has a fill.
    let agreed = |parts: &[(bool, Part)]| -> Option<Fill> {
        let mut fills = parts
            .iter()
            .filter(|(on, _)| *on)
            .filter_map(|(_, p)| part(*p));
        let first = fills.next()?;
        Some(if fills.all(|f| f == first) {
            first
        } else {
            Fill::Unknown
        })
    };
    let corners = [
        (top && left, Part::Nw),
        (top && right, Part::Ne),
        (bottom && left, Part::Sw),
        (bottom && right, Part::Se),
    ];
    let edges = [
        (top, Part::FirstRow),
        (bottom, Part::LastRow),
        (left, Part::FirstCol),
        (right, Part::LastCol),
    ];
    if let Some(fill) = agreed(&corners).or_else(|| agreed(&edges)) {
        return fill;
    }
    let whole = part(Part::Whole).unwrap_or(Fill::Clear);
    // The first row and column are outside the bands, which start
    // after them.
    let row = (c.row - usize::from(f.first_row && c.row > 0)) / grid.band.0.max(1);
    let col = (c.col - usize::from(f.first_col && c.col > 0)) / grid.band.1.max(1);
    let band_h = f.band_row && !top;
    let band_v = f.band_col && !left;
    let bands = [
        (band_h && row.is_multiple_of(2), Part::Band1H),
        (band_h && !row.is_multiple_of(2), Part::Band2H),
        (band_v && col.is_multiple_of(2), Part::Band1V),
        (band_v && !col.is_multiple_of(2), Part::Band2V),
    ];
    match agreed(&bands) {
        None => whole,
        // Whether bands run through a last row or column without a
        // fill of its own is not certain.
        Some(b) if (bottom || right) && b != whole => Fill::Unknown,
        Some(b) => b,
    }
}
