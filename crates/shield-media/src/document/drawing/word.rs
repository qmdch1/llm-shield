//! Theme colours of a WordprocessingML document: an element that names a
//! theme colour (`w:themeColor`, `w:themeFill`) is drawn in it, whatever
//! the plain value next to it says. And cell shading from table styles
//! (`w:style` of type `table` in `styles.xml`).

use std::collections::HashMap;
use std::rc::Rc;

use super::names::named;
use super::table::{part_fill, Flags, Grid, Part, PartFills, Spot};
use super::{coverage, pattern, Fill, Model, Rgb, Scheme, Theme};
use crate::document::ooxml::hex_color;
use crate::document::xml::{Handler, Ns, Start};
use crate::document::Ctx;

/// Two readings of a value: as drawn with the theme ([`DRAWN`], what Word
/// shows), and as stored next to it ([`STORED`], what a reader that does
/// not apply themes shows). They differ only where they contradict each
/// other.
pub(in crate::document) type Both<T> = [T; 2];
pub(in crate::document) const DRAWN: usize = 0;
pub(in crate::document) const STORED: usize = 1;

/// Whether a stored colour is another one than `drawn`, not the same one
/// rounded differently: a channel differs by more than 16 of 255 levels.
pub(in crate::document) fn contradicts(stored: Rgb, drawn: Rgb) -> bool {
    let far = |a: u8, b: u8| a.abs_diff(b) > 16;
    far(stored.0, drawn.0) || far(stored.1, drawn.1) || far(stored.2, drawn.2)
}

/// A colour attribute of WordprocessingML: hexadecimal, or (which Word also
/// reads, though the schema has none) one of the HTML names.
fn plain_color(v: &str) -> Option<Rgb> {
    hex_color(v).or_else(|| named(v))
}

fn is_auto(v: &str) -> bool {
    v.trim().eq_ignore_ascii_case("auto")
}

/// Names of `w:themeColor`, the attribute of `w:clrSchemeMapping` that
/// maps each (if any) and the theme colour it is without a mapping.
const NAMES: [(&str, &str, &str); 16] = [
    ("background1", "bg1", "lt1"),
    ("text1", "t1", "dk1"),
    ("background2", "bg2", "lt2"),
    ("text2", "t2", "dk2"),
    ("dark1", "", "dk1"),
    ("light1", "", "lt1"),
    ("dark2", "", "dk2"),
    ("light2", "", "lt2"),
    ("accent1", "accent1", "accent1"),
    ("accent2", "accent2", "accent2"),
    ("accent3", "accent3", "accent3"),
    ("accent4", "accent4", "accent4"),
    ("accent5", "accent5", "accent5"),
    ("accent6", "accent6", "accent6"),
    ("hyperlink", "hyperlink", "hlink"),
    ("followedHyperlink", "followedHyperlink", "folHlink"),
];

/// The theme colours of a document by their `w:themeColor` name.
#[derive(Debug, Default)]
pub(in crate::document) struct WordColors(Scheme);

impl WordColors {
    pub(in crate::document) fn new(theme: &Theme, map: &HashMap<String, String>) -> Self {
        // A mapping names theme colours in the long form (`light1`).
        let own = |long: &str| {
            let (_, _, short) = NAMES[4..].iter().find(|(n, _, _)| *n == long)?;
            theme.colors.get(*short).copied()
        };
        let mut colors = Scheme::new();
        for (name, attr, short) in NAMES {
            let c = match map.get(attr) {
                Some(to) => own(to),
                None => theme.colors.get(short).copied(),
            };
            if let Some(c) = c {
                colors.insert(name.to_string(), c);
            }
        }
        Self(colors)
    }

    /// The same colours by their DrawingML names, for text effects and
    /// shapes.
    pub(in crate::document) fn scheme(&self) -> Scheme {
        let mut out = Scheme::new();
        for (name, attr, short) in NAMES {
            let drawing = match attr {
                "t1" => "tx1",
                "t2" => "tx2",
                "bg1" | "bg2" => attr,
                _ => short,
            };
            if let Some(c) = self.0.get(name) {
                out.insert(drawing.to_string(), *c);
            }
        }
        out
    }

    /// The colour an element gives: the theme colour its attribute
    /// `theme` names, with the tint or shade of `tint` / `shade`, or the
    /// plain value of `plain`.
    fn color(
        &self,
        e: &Start<'_>,
        plain: &str,
        [theme, tint, shade]: [&str; 3],
    ) -> Option<Both<Rgb>> {
        let stored = e.attr(plain).and_then(plain_color);
        let named = e.attr(theme).and_then(|n| self.0.get(n.trim()));
        let Some(base) = named else {
            return stored.map(|c| [c; 2]);
        };
        let part = |k: &str| {
            let v = u8::from_str_radix(e.attr(k)?.trim(), 16).ok()?;
            Some(f64::from(v) / 255.0)
        };
        let drawn = match (part(tint), part(shade)) {
            (None, None) => *base,
            (tint, shade) => {
                let [h, s, l] = Model::new(*base).hsl();
                // `tint` of the colour, the rest white; `shade` of it.
                let l = match (tint, shade) {
                    (Some(t), _) => l * t + (1.0 - t),
                    (None, shade) => l * shade.unwrap_or(1.0),
                };
                Model::Hsl([h, s, l]).to_rgb8()
            }
        };
        let stored = stored.filter(|c| contradicts(*c, drawn));
        Some([drawn, stored.unwrap_or(drawn)])
    }

    /// The colour of `w:color` (`Some(None)`: automatic). `None`: a value
    /// Word does not read, as if the element were not there.
    ///
    /// An automatic colour is never hidden text: it is not stored, the
    /// application takes black or white, whichever stands out from what is
    /// under the text (17.3.2.6).
    pub(in crate::document) fn text(&self, e: &Start<'_>) -> Option<Option<Both<Rgb>>> {
        let color = self.color(e, "val", ["themeColor", "themeTint", "themeShade"]);
        let auto = || e.attr("val").is_some_and(is_auto);
        color.map(Some).or_else(|| auto().then_some(None))
    }

    /// The colour of `w:background`, or of the pattern of `w:shd`.
    pub(in crate::document) fn page(&self, e: &Start<'_>) -> Option<Both<Rgb>> {
        self.color(e, "color", ["themeColor", "themeTint", "themeShade"])
    }

    /// The fill of `w:shd`: its fill colour, or the colour of its pattern
    /// where that is solid, or what the pattern makes of the two.
    pub(in crate::document) fn shading(&self, e: &Start<'_>) -> Both<Fill> {
        let paper = || {
            let names = ["themeFill", "themeFillTint", "themeFillShade"];
            let mut fill = self
                .color(e, "fill", names)
                .map_or([None; 2], |c| c.map(Some));
            if e.attr("fill").is_some_and(is_auto) {
                fill[STORED] = None;
            }
            fill
        };
        // The automatic pattern colour is black.
        let ink = || self.page(e).unwrap_or([(0, 0, 0); 2]);
        let share = match e.attr("val") {
            None | Some("clear") => return paper().map(|p| p.map_or(Fill::Clear, Fill::Solid)),
            Some("nil") => return [Fill::Clear; 2],
            Some("solid") => return ink().map(Fill::Solid),
            Some(v) if v.ends_with("Stripe") || v.ends_with("Cross") => None,
            Some(v) => match coverage(v) {
                None => return [Fill::Unknown; 2],
                share => share,
            },
        };
        let (ink, paper) = (ink(), paper());
        [DRAWN, STORED].map(|r| match paper[r] {
            Some(p) => pattern(ink[r], p, share),
            None => Fill::Lattice(ink[r], share),
        })
    }
}

/// Reads the colour mapping of `word/settings.xml`.
#[derive(Debug, Default)]
pub(in crate::document) struct MappingScan {
    pub map: HashMap<String, String>,
}

impl Handler for MappingScan {
    fn start(&mut self, e: &Start<'_>, _cx: &mut Ctx<'_>) {
        if e.is(Ns::W, "clrSchemeMapping") {
            for (_, attr, _) in NAMES {
                if let Some(v) = e.attr(attr).filter(|v| v.len() <= 32) {
                    self.map.insert(attr.to_string(), v.to_string());
                }
            }
        }
    }
    fn end(&mut self, _: Ns, _: &str, _: &mut Ctx<'_>) {}
    fn text(&mut self, _: &str, _: &mut Ctx<'_>) {}
}

/// Table styles kept. Word lists about a hundred in a full template.
const MAX_TABLE_STYLES: usize = 4096;
/// Styles followed along `w:basedOn`.
const MAX_BASED_ON: usize = 16;

/// The cell shading and text colours of a table style.
#[derive(Debug, Default, Clone)]
struct Shading {
    parts: Both<PartFills>,
    /// (`Fill::Unknown`: automatic, which stands out from any shading.)
    text: Both<PartFills>,
    /// Rows and columns per band.
    band: (Option<usize>, Option<usize>),
}

/// The table styles of `styles.xml` that shade cells or colour their text,
/// by style id.
#[derive(Debug, Default)]
pub(in crate::document) struct WordTableStyles {
    styles: HashMap<String, (Shading, Option<String>)>,
    /// There were more than are kept.
    more: bool,
    /// The style and part being read (`None`: a part Shield does not
    /// know).
    cur: Option<(String, Shading, Option<String>)>,
    part: Option<usize>,
    in_tcpr: bool,
}

impl WordTableStyles {
    /// An element start in `styles.xml`.
    pub(in crate::document) fn start(&mut self, e: &Start<'_>, colors: &WordColors) {
        if e.local == "style" {
            self.part = Some(Part::Whole as usize);
            self.cur = e
                .attr("styleId")
                .filter(|_| e.attr("type") == Some("table"))
                .map(|id| (id.to_string(), Shading::default(), None));
            return;
        }
        let Some((_, shading, based_on)) = &mut self.cur else {
            return;
        };
        match e.local {
            "basedOn" => *based_on = e.attr("val").map(str::to_string),
            "tblStylePr" => {
                self.part = match e.attr("type") {
                    Some("wholeTable") => Some(Part::Whole),
                    Some("band1Horz") => Some(Part::Band1H),
                    Some("band2Horz") => Some(Part::Band2H),
                    Some("band1Vert") => Some(Part::Band1V),
                    Some("band2Vert") => Some(Part::Band2V),
                    Some("firstCol") => Some(Part::FirstCol),
                    Some("lastCol") => Some(Part::LastCol),
                    Some("firstRow") => Some(Part::FirstRow),
                    Some("lastRow") => Some(Part::LastRow),
                    Some("nwCell") => Some(Part::Nw),
                    Some("neCell") => Some(Part::Ne),
                    Some("swCell") => Some(Part::Sw),
                    Some("seCell") => Some(Part::Se),
                    _ => None,
                }
                .map(|p| p as usize);
            }
            "tcPr" => self.in_tcpr = true,
            "shd" if self.in_tcpr => {
                if let Some(part) = self.part {
                    for (parts, f) in shading.parts.iter_mut().zip(colors.shading(e)) {
                        parts[part] = Some(f);
                    }
                }
            }
            // Only run properties have this element.
            "color" => {
                if let (Some(part), Some(c)) = (self.part, colors.text(e)) {
                    let fills = c.map_or([Fill::Unknown; 2], |c| c.map(Fill::Solid));
                    for (parts, f) in shading.text.iter_mut().zip(fills) {
                        parts[part] = Some(f);
                    }
                }
            }
            "tblStyleRowBandSize" => shading.band.0 = number(e),
            "tblStyleColBandSize" => shading.band.1 = number(e),
            _ => {}
        }
    }

    /// An element end in `styles.xml`.
    pub(in crate::document) fn end(&mut self, local: &str) {
        match local {
            "style" => {
                if let Some((id, shading, based_on)) = self.cur.take() {
                    if self.styles.len() < MAX_TABLE_STYLES {
                        self.styles.insert(id, (shading, based_on));
                    } else {
                        self.more = true;
                    }
                }
            }
            "tblStylePr" => self.part = Some(Part::Whole as usize),
            "tcPr" => self.in_tcpr = false,
            _ => {}
        }
    }

    /// Shading and text colours of style `id` with what it inherits.
    /// `None`: it has none.
    fn get(&self, id: &str) -> Option<Shading> {
        let mut out = Shading::default();
        let mut next = Some(id);
        for step in 0.. {
            let Some(id) = next else { break };
            let style = self.styles.get(id);
            if step == MAX_BASED_ON || (style.is_none() && self.more) {
                for parts in out.parts.iter_mut().chain(&mut out.text) {
                    parts[Part::Whole as usize] = Some(Fill::Unknown);
                }
                break;
            }
            let Some((s, based_on)) = style else { break };
            for (ours, theirs) in [(&mut out.parts, &s.parts), (&mut out.text, &s.text)] {
                for (o, p) in ours.iter_mut().flatten().zip(theirs.iter().flatten()) {
                    *o = o.or(*p);
                }
            }
            out.band = (out.band.0.or(s.band.0), out.band.1.or(s.band.1));
            next = based_on.as_deref();
        }
        let mut given = out.parts[DRAWN].iter().chain(&out.text[DRAWN]);
        given.any(Option::is_some).then_some(out)
    }
}

/// The number in `w:val`.
fn number(e: &Start<'_>) -> Option<usize> {
    e.attr("val")?.trim().parse().ok()
}

/// Ways in which text of a story is not to be told from what is under it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::document) enum Alike {
    /// The shading of the text or the page.
    Background,
    /// The fill of its text box.
    TextBox,
    /// The page, under a text box that may lie over something else.
    Page,
    /// The page, in a building block that is put on other pages.
    Block,
    /// What is under it, but for a shadow or glow of the letters.
    Haloed,
    /// The background by the stored colours only ([`STORED`]).
    Stored,
}

impl Alike {
    pub(in crate::document) const ALL: [Alike; 6] = [
        Self::Background,
        Self::TextBox,
        Self::Page,
        Self::Block,
        Self::Haloed,
        Self::Stored,
    ];
}

/// Characters of hidden text, by [`Alike`].
pub(in crate::document) type Hidden = [usize; Alike::ALL.len()];

/// A table of a story while it is read.
#[derive(Debug, Default)]
struct WordTable {
    style: Option<Rc<Shading>>,
    grid: Grid,
    /// The table says which parts of the style it uses.
    look: bool,
    rows: usize,
    next_col: usize,
    /// Text in the current row that is hidden if another row follows, and
    /// if it is the last one.
    open: [Hidden; 2],
}

#[derive(Debug)]
struct WordCell {
    /// Own shading (`Some(Fill::Clear)`: explicitly none).
    own: Option<Both<Fill>>,
    at: Spot,
    /// Index of its table, if it is in one.
    table: Option<usize>,
}

/// The open tables and cells of a story, innermost last.
#[derive(Debug, Default)]
pub(in crate::document) struct WordTables {
    tables: Vec<WordTable>,
    cells: Vec<WordCell>,
    /// Table styles looked up so far.
    styles: HashMap<String, Option<Rc<Shading>>>,
}

impl WordTables {
    /// An element start; `parent` and `above` are the elements it is in.
    /// Returns the hidden text of a row that ended.
    pub(in crate::document) fn start(
        &mut self,
        e: &Start<'_>,
        parent: &str,
        above: &str,
        styles: &WordTableStyles,
    ) -> Hidden {
        match e.local {
            "tbl" => self.tables.push(WordTable::default()),
            "tc" => {
                let table = self.tables.len().checked_sub(1);
                let mut at = Spot::default();
                if let Some(t) = self.tables.last_mut() {
                    at.row = t.rows.saturating_sub(1);
                    at.col = t.next_col;
                    t.next_col = t.next_col.saturating_add(1);
                }
                self.cells.push(WordCell {
                    own: None,
                    at,
                    table,
                });
            }
            _ => {}
        }
        let Some(t) = self.tables.last_mut() else {
            return Hidden::default();
        };
        match (parent, e.local) {
            (_, "tr") => {
                t.rows += 1;
                t.next_col = 0;
                return std::mem::take(&mut t.open)[0];
            }
            ("tblPr", "tblStyle") => {
                let id = e.attr("val").unwrap_or("");
                let s = match self.styles.get(id) {
                    Some(s) => s.clone(),
                    None => {
                        let s = styles.get(id).map(Rc::new);
                        self.styles.insert(id.to_string(), s.clone());
                        s
                    }
                };
                if let Some(s) = &s {
                    t.grid.band = (s.band.0.unwrap_or(1), s.band.1.unwrap_or(1));
                }
                t.style = s;
            }
            ("tblPr", "tblLook") => {
                let bits = e
                    .attr("val")
                    .and_then(|v| u32::from_str_radix(v.trim(), 16).ok())
                    .unwrap_or(0);
                let on = |k: &str, bit: u32| match e.attr(k) {
                    Some(v) => matches!(v.trim(), "1" | "true" | "on"),
                    None => bits & bit != 0,
                };
                t.look = true;
                t.grid.flags = Flags {
                    first_row: on("firstRow", 0x20),
                    last_row: on("lastRow", 0x40),
                    first_col: on("firstColumn", 0x80),
                    last_col: on("lastColumn", 0x100),
                    band_row: !on("noHBand", 0x200),
                    band_col: !on("noVBand", 0x400),
                    rtl: t.grid.flags.rtl,
                };
            }
            // Exceptions for single rows are not followed.
            ("tblPrEx", "tblLook") => t.look = false,
            ("tblPr", "bidiVisual") => t.grid.flags.rtl = true,
            ("tblGrid", "gridCol") if above == "tbl" => t.grid.cols += 1,
            ("trPr", "gridBefore") => {
                t.next_col = t.next_col.saturating_add(number(e).unwrap_or(0));
            }
            ("tcPr", "gridSpan") => {
                let n = number(e).unwrap_or(1).max(1);
                t.next_col = t.next_col.saturating_add(n - 1);
                if let Some(c) = self.cells.last_mut() {
                    c.at.wide = n > 1;
                }
            }
            _ => {}
        }
        Hidden::default()
    }

    pub(in crate::document) fn end_cell(&mut self) {
        self.cells.pop();
    }

    /// End of a table: the hidden text of its last row.
    pub(in crate::document) fn end_table(&mut self) -> Hidden {
        self.tables.pop().map_or(Hidden::default(), |t| t.open[1])
    }

    /// Shading of the current cell's own.
    pub(in crate::document) fn shade(&mut self, fill: Both<Fill>) {
        if let Some(c) = self.cells.last_mut() {
            c.own = Some(fill);
        }
    }

    /// The fill under the text of the current cell (`None`: no cell is
    /// shaded), if its row is followed by another one, and if it is the
    /// last. `reading`: [`DRAWN`] or [`STORED`].
    pub(in crate::document) fn fill(&self, reading: usize) -> [Option<Fill>; 2] {
        self.first(|c, last| match c.own {
            Some(own) => own[reading],
            None => self.styled(c, last, |s| &s.parts[reading]),
        })
    }

    /// The colour the table style gives the text of the current cell
    /// (`Fill::Unknown`: automatic, or not the same in a last row as in
    /// another).
    pub(in crate::document) fn text(&self) -> Option<Both<Fill>> {
        let of = |reading: usize| {
            let [a, b] = self.first(|c, last| self.styled(c, last, |s| &s.text[reading]));
            match (a, b) {
                (None, None) => None,
                (Some(a), Some(b)) => Some(a.either(b)),
                _ => Some(Fill::Unknown),
            }
        };
        Some([of(DRAWN)?, of(STORED)?])
    }

    /// What the innermost cell that has one gives, if its row is followed
    /// by another one, and if it is the last.
    fn first(&self, of: impl Fn(&WordCell, bool) -> Fill) -> [Option<Fill>; 2] {
        let mut out = [None; 2];
        for (i, c) in self.cells.iter().rev().enumerate() {
            let [mut a, mut b] = [false, true].map(|last| of(c, last));
            // A row of an outer table is judged without its place.
            if i > 0 && a != b {
                (a, b) = (Fill::Unknown, Fill::Unknown);
            }
            for (o, f) in out.iter_mut().zip([a, b]) {
                if f != Fill::Clear {
                    *o = o.or(Some(f));
                }
            }
            if out.iter().all(Option::is_some) {
                break;
            }
        }
        out
    }

    /// What the parts of the table style give a cell.
    fn styled(&self, c: &WordCell, last: bool, parts: impl Fn(&Shading) -> &PartFills) -> Fill {
        let table = c.table.and_then(|i| self.tables.get(i));
        let Some((t, s)) = table.and_then(|t| Some((t, t.style.as_ref()?))) else {
            return Fill::Clear;
        };
        let parts = parts(s);
        if t.look {
            return part_fill(&t.grid, c.at, last, parts);
        }
        let whole = Part::Whole as usize;
        let only_whole = parts
            .iter()
            .enumerate()
            .all(|(i, p)| i == whole || p.is_none());
        match parts[whole] {
            _ if !only_whole => Fill::Unknown,
            f => f.unwrap_or(Fill::Clear),
        }
    }

    /// `n` characters that are hidden only if the row is (`last`), or is
    /// not, the last one.
    pub(in crate::document) fn defer(&mut self, n: usize, last: bool, why: Alike) {
        if let Some(t) = self.tables.last_mut() {
            t.open[usize::from(last)][why as usize] += n;
        }
    }

    /// Starts a text box, whose tables are its own: returns those around
    /// it, for [`Self::resume`].
    pub(in crate::document) fn enter_box(&mut self) -> WordTables {
        let inner = WordTables {
            styles: std::mem::take(&mut self.styles),
            ..WordTables::default()
        };
        std::mem::replace(self, inner)
    }

    /// Goes on with the tables around a text box after its end.
    pub(in crate::document) fn resume(&mut self, outer: WordTables) {
        let styles = std::mem::take(&mut self.styles);
        *self = WordTables { styles, ..outer };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The variants of accent 1 in Word's palette and the values Word
    /// stores next to them, to within 2 of 255 levels (Word computes in
    /// steps of 1/240).
    #[test]
    fn theme_tints_and_shades_match_word() {
        for (tint, shade, want) in [
            (Some("33"), None, "D9E2F3"),
            (Some("66"), None, "B4C6E7"),
            (Some("99"), None, "8EAADB"),
            (None, Some("BF"), "2F5496"),
            (None, Some("80"), "1F3763"),
        ] {
            let mut theme = Theme::default();
            theme
                .colors
                .insert("accent1".into(), hex_color("4472C4").expect("hex"));
            let colors = WordColors::new(&theme, &HashMap::new());
            let attr = |local: &str, value: &str| crate::document::xml::Attr {
                prefix: "w".into(),
                local: local.into(),
                value: value.into(),
            };
            let mut attrs = vec![attr("val", "000000"), attr("themeColor", "accent1")];
            attrs.extend(tint.map(|v| attr("themeTint", v)));
            attrs.extend(shade.map(|v| attr("themeShade", v)));
            let got = colors
                .text(&Start {
                    ns: Ns::W,
                    local: "color",
                    attrs: &attrs,
                })
                .flatten()
                .expect("colour")[DRAWN];
            let want = hex_color(want).expect("hex");
            let near = |a: u8, b: u8| a.abs_diff(b) <= 2;
            assert!(
                near(got.0, want.0) && near(got.1, want.1) && near(got.2, want.2),
                "{tint:?} {shade:?}: {got:02X?}, Word stores {want:02X?}"
            );
        }
    }
}
