//! The colour of slide text that has none of its own.
//!
//! Text takes its colour from the first of these that gives one, for the
//! level of its paragraph:
//!
//! 1. the list style of its shape (`p:txBody/a:lstStyle`),
//! 2. the placeholder of the layout the shape fills, then that of the
//!    master,
//! 3. the font reference of the shape's style (`p:style/a:fontRef`),
//! 4. the master's text style for the kind of placeholder (`p:txStyles`),
//! 5. the presentation's default text style,
//! 6. the first text colour of the theme.
//!
//! That is all there is: the chain has no links between styles and cannot
//! be longer. Where applications order two of these differently, or it is
//! not certain which placeholder is meant, both colours count, or none.

use std::collections::HashMap;
use std::rc::Rc;

use super::{style_index, Fill, FillReader, FillSpec, Scheme, Theme, MAX_STYLE_OPS};
use crate::document::xml::{Ns, Start};

/// Levels of a list style.
const LEVELS: usize = 9;
/// The entry for all levels (`a:defPPr`), which applications do not read
/// alike.
const ANY_LEVEL: usize = LEVELS;

/// What a level of a list style says of its letters.
#[derive(Debug, Clone, Default)]
struct Level {
    fill: Option<FillSpec>,
    line: Option<FillSpec>,
    /// Shadow or glow.
    halo: Option<FillSpec>,
}

/// A list style (`CT_TextListStyle`): the levels it has.
#[derive(Debug, Clone, Default)]
pub(in crate::document) struct ListStyle(Vec<(usize, Level)>);

impl ListStyle {
    fn pick(&self, level: usize, of: fn(&Level) -> Option<&FillSpec>) -> Option<Given<'_>> {
        let at = |l: usize| {
            let mut found = self.0.iter().rev().filter(|(i, _)| *i == l);
            found.find_map(|(_, l)| of(l))
        };
        match at(level) {
            Some(f) => Some(Given::Fill(f)),
            None => at(ANY_LEVEL).map(|_| Given::Uncertain),
        }
    }

    /// Estimated bytes held.
    pub(in crate::document) fn held(&self) -> usize {
        let of = |f: &Option<FillSpec>| f.as_ref().map_or(0, FillSpec::held);
        let levels = self.0.iter();
        64 + levels
            .map(|(_, l)| size_of::<Level>() + of(&l.fill) + of(&l.line) + of(&l.halo))
            .sum::<usize>()
    }
}

/// An effect of DrawingML or of a Word run that draws something around the
/// letters which they can be made out by: one that is neither behind them
/// nor far from them, and not blurred into a haze.
pub(in crate::document) fn is_halo(e: &Start<'_>) -> bool {
    // In EMU. Half a point: the least that shows beside the letters.
    const SEEN: i64 = 6_350;
    // A hundred points: a shadow further away is not beside them.
    const FAR: i64 = 1_270_000;
    // Twenty points: the widest glow Office offers has 18, and the shadows
    // of its styles are blurred by 1 to 8. A wider blur leaves a haze
    // without the shapes of the letters.
    const HAZE: i64 = 254_000;
    if !matches!(e.ns, Ns::A | Ns::W14) {
        return false;
    }
    let size = |name: &str| e.attr(name).and_then(|v| v.parse::<i64>().ok());
    match e.local {
        "outerShdw" | "innerShdw" | "prstShdw" | "shadow" => {
            let (blur, dist) = (size("blurRad").unwrap_or(0), size("dist").unwrap_or(0));
            (0..=HAZE).contains(&blur) && (0..=FAR).contains(&dist) && blur.max(dist) >= SEEN
        }
        "glow" => size("rad").is_some_and(|r| (SEEN..=HAZE).contains(&r)),
        _ => false,
    }
}

enum Given<'a> {
    Fill(&'a FillSpec),
    Uncertain,
}

/// What a fill inside `a:defRPr` is for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Place {
    #[default]
    Letters,
    Line,
    /// Effects, and one of them that surrounds the letters.
    Effects,
    Halo,
}

/// Reads the children of a list style element.
#[derive(Debug, Default)]
pub(in crate::document) struct ListStyleReader {
    /// Elements open below the list style, without those of a fill.
    depth: usize,
    level: Option<usize>,
    in_run: bool,
    place: Place,
    fill: Option<FillReader>,
    style: ListStyle,
}

impl ListStyleReader {
    pub(in crate::document) fn start(&mut self, e: &Start<'_>) {
        if let Some(f) = &mut self.fill {
            f.start(e);
            return;
        }
        let drawing = e.ns == Ns::A;
        match self.depth {
            0 => {
                self.level = match e.local {
                    "defPPr" => Some(ANY_LEVEL),
                    l => l
                        .strip_prefix("lvl")
                        .and_then(|l| l.strip_suffix("pPr"))
                        .and_then(|n| n.parse::<usize>().ok())
                        .filter(|n| (1..=LEVELS).contains(n))
                        .map(|n| n - 1),
                }
                .filter(|_| drawing);
            }
            1 => self.in_run = drawing && e.local == "defRPr",
            2 if self.in_run && drawing && e.local == "ln" => self.place = Place::Line,
            2 if self.in_run && drawing && e.local == "effectLst" => self.place = Place::Effects,
            3 if self.place == Place::Effects && is_halo(e) => self.place = Place::Halo,
            2..=4
                if self.in_run
                    && self.depth
                        == match self.place {
                            Place::Letters => 2,
                            Place::Line => 3,
                            Place::Effects | Place::Halo => 4,
                        } =>
            {
                self.fill = FillReader::open(e);
                if self.fill.is_some() {
                    return;
                }
            }
            _ => {}
        }
        self.depth += 1;
    }

    /// An element end. `true`: it was the list style itself.
    pub(in crate::document) fn end(&mut self) -> bool {
        if let Some(f) = &mut self.fill {
            if f.end() {
                let spec = self.fill.take().and_then(FillReader::finish);
                if let (Some(level), Some(spec)) = (self.level, spec) {
                    let mut l = Level::default();
                    *match self.place {
                        Place::Letters => &mut l.fill,
                        Place::Line => &mut l.line,
                        Place::Effects | Place::Halo => &mut l.halo,
                    } = Some(spec.of_text());
                    // Three per level at most in a valid file; more are not
                    // read (a later one would win).
                    if self.style.0.len() < 4 * LEVELS {
                        self.style.0.push((level, l));
                    }
                }
            }
            return false;
        }
        if self.depth == 0 {
            return true;
        }
        self.depth -= 1;
        match self.depth {
            3 if self.place == Place::Halo => self.place = Place::Effects,
            2 => self.place = Place::Letters,
            1 => self.in_run = false,
            _ => {}
        }
        false
    }

    pub(in crate::document) fn finish(self) -> ListStyle {
        self.style
    }
}

/// Kinds of placeholders that share a text style.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Family {
    Title,
    Body,
    Date,
    Footer,
    Number,
    Other,
}

/// What `p:ph` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::document) struct Placeholder {
    family: Family,
    idx: u32,
}

impl Placeholder {
    pub(in crate::document) fn parse(e: &Start<'_>) -> Self {
        Self {
            family: match e.attr("type").unwrap_or("obj") {
                "title" | "ctrTitle" => Family::Title,
                "body" | "subTitle" | "obj" | "pic" | "chart" | "tbl" | "clipArt" | "dgm"
                | "media" => Family::Body,
                "dt" => Family::Date,
                "ftr" => Family::Footer,
                "sldNum" => Family::Number,
                _ => Family::Other,
            },
            idx: e
                .attr("idx")
                .map_or(0, |v| v.trim().parse().unwrap_or(u32::MAX)),
        }
    }
}

/// A fill of a shape as written: the fill itself, or the colour given to a
/// theme style.
#[derive(Debug, Clone)]
struct ShapeFill {
    style: Option<u32>,
    fill: FillSpec,
}

/// A placeholder of a layout or master.
#[derive(Debug, Clone, Default)]
struct Slot {
    list: ListStyle,
    fill: Option<ShapeFill>,
}

/// The placeholders of a part (`None`: more than one answers to a name).
type Slots<K> = HashMap<K, Option<Rc<Slot>>>;

/// What a layout, a master or the presentation says of inherited text.
#[derive(Debug, Default)]
pub(in crate::document) struct TextParts {
    by_idx: Slots<(Family, u32)>,
    by_family: Slots<Family>,
    title: ListStyle,
    body: ListStyle,
    other: ListStyle,
    /// `p:defaultTextStyle` of the presentation.
    default: ListStyle,
    held: usize,
}

impl TextParts {
    /// Estimated bytes held.
    pub(in crate::document) fn held(&self) -> usize {
        self.held
    }

    fn add(&mut self, ph: Placeholder, slot: Slot) {
        self.held += 256 + slot.list.held() + slot.fill.as_ref().map_or(0, |f| f.fill.held());
        let slot = Some(Rc::new(slot));
        self.by_idx
            .entry((ph.family, ph.idx))
            .and_modify(|s| *s = None)
            .or_insert_with(|| slot.clone());
        self.by_family
            .entry(ph.family)
            .and_modify(|s| *s = None)
            .or_insert(slot);
    }

    /// The placeholder of this layout a shape of a slide fills.
    /// `Err`: not certain.
    fn on_layout(&self, ph: Placeholder) -> Result<Option<&Slot>, ()> {
        let slot = match self.by_idx.get(&(ph.family, ph.idx)) {
            Some(s) => s,
            // Titles, dates and the like are there once, whatever their
            // index.
            None if ph.family != Family::Body => match self.by_family.get(&ph.family) {
                Some(s) => s,
                None => return Ok(None),
            },
            None => return Ok(None),
        };
        slot.as_deref().map(Some).ok_or(())
    }

    /// The placeholder of this master for a kind of text.
    fn on_master(&self, ph: Placeholder) -> Result<Option<&Slot>, ()> {
        match self.by_family.get(&ph.family) {
            Some(s) => s.as_deref().map(Some).ok_or(()),
            None => Ok(None),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tag {
    Shape,
    Props,
    Style,
    FillRef(u32),
    Other,
}

#[derive(Debug, Clone, Copy)]
enum Target {
    Shape,
    Title,
    Body,
    Other,
    Default,
}

/// Reads [`TextParts`] while the part is walked.
#[derive(Debug, Default)]
pub(in crate::document) struct TextScan {
    pub parts: TextParts,
    stack: Vec<Tag>,
    ph: Option<Placeholder>,
    slot: Slot,
    fill: Option<(Option<u32>, FillReader)>,
    list: Option<(Target, ListStyleReader)>,
}

impl TextScan {
    pub(in crate::document) fn start(&mut self, e: &Start<'_>) {
        if let Some((_, l)) = &mut self.list {
            l.start(e);
            return;
        }
        if let Some((_, f)) = &mut self.fill {
            f.start(e);
            return;
        }
        let parent = self.stack.last().copied().unwrap_or(Tag::Other);
        let style = match parent {
            Tag::Props => Some(None),
            Tag::FillRef(i) => Some(Some(i)),
            _ => None,
        };
        if let Some(style) = style {
            self.fill = FillReader::open(e).map(|f| (style, f));
            if self.fill.is_some() {
                return;
            }
        }
        let target = match (e.ns, e.local) {
            (Ns::A, "lstStyle") => Some(Target::Shape),
            (Ns::P, "titleStyle") => Some(Target::Title),
            (Ns::P, "bodyStyle") => Some(Target::Body),
            (Ns::P, "otherStyle") => Some(Target::Other),
            (Ns::P, "defaultTextStyle") => Some(Target::Default),
            _ => None,
        };
        if let Some(target) = target {
            self.list = Some((target, ListStyleReader::default()));
            return;
        }
        let tag = match (e.ns, e.local) {
            (Ns::P, "sp") => {
                self.ph = None;
                self.slot = Slot::default();
                Tag::Shape
            }
            (Ns::P, "ph") => {
                self.ph = Some(Placeholder::parse(e));
                Tag::Other
            }
            (Ns::P, "spPr") if parent == Tag::Shape => Tag::Props,
            (Ns::P, "style") if parent == Tag::Shape => Tag::Style,
            (Ns::A, "fillRef") if parent == Tag::Style => {
                Tag::FillRef(e.attr("idx").map_or(u32::MAX, style_index))
            }
            _ => Tag::Other,
        };
        self.stack.push(tag);
    }

    pub(in crate::document) fn end(&mut self) {
        if let Some((_, l)) = &mut self.list {
            if l.end() {
                if let Some((target, l)) = self.list.take() {
                    let l = l.finish();
                    let p = &mut self.parts;
                    if !matches!(target, Target::Shape) {
                        p.held += l.held();
                    }
                    *match target {
                        Target::Shape => &mut self.slot.list,
                        Target::Title => &mut p.title,
                        Target::Body => &mut p.body,
                        Target::Other => &mut p.other,
                        Target::Default => &mut p.default,
                    } = l;
                }
            }
            return;
        }
        if let Some((_, f)) = &mut self.fill {
            if f.end() {
                if let Some((style, f)) = self.fill.take() {
                    if let Some(fill) = f.finish() {
                        // The shape's own fill comes first.
                        let fill = fill.bounded();
                        self.slot.fill.get_or_insert(ShapeFill { style, fill });
                    }
                }
            }
            return;
        }
        if self.stack.pop() == Some(Tag::Shape) {
            if let Some(ph) = self.ph.take() {
                let slot = std::mem::take(&mut self.slot);
                self.parts.add(ph, slot);
            }
        }
    }
}

/// The parts the text of a slide inherits from.
#[derive(Debug, Clone, Default)]
pub(in crate::document) struct SlideText {
    pub layout: Rc<TextParts>,
    pub master: Rc<TextParts>,
    pub presentation: Rc<TextParts>,
    /// Colours of the layout, if it maps them otherwise than the slide: it
    /// is not certain which map applies to what the slide inherits.
    pub layout_scheme: Option<Rc<Scheme>>,
}

/// Letters as they are inherited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::document) struct Letters {
    pub fill: Fill,
    pub line: Fill,
    pub halo: Fill,
}

/// What a shape (or table cell) says of its text.
#[derive(Debug, Clone, Copy)]
pub(in crate::document) struct TextPlace<'a> {
    pub ph: Option<Placeholder>,
    pub list: &'a ListStyle,
    /// The colour of the font reference in its style.
    pub font: Option<Fill>,
    pub level: usize,
}

impl SlideText {
    fn resolve(&self, f: &FillSpec, scheme: &Scheme) -> Fill {
        let own = f.resolve(scheme, Fill::Unknown);
        match &self.layout_scheme {
            Some(s) => own.either(f.resolve(s, Fill::Unknown)),
            None => own,
        }
    }

    /// The first of `lists` that has what `of` picks.
    fn first(
        &self,
        lists: &[Option<&ListStyle>],
        level: usize,
        of: fn(&Level) -> Option<&FillSpec>,
        scheme: &Scheme,
    ) -> Option<Fill> {
        let mut given = lists.iter().flatten().filter_map(|l| l.pick(level, of));
        Some(match given.next()? {
            Given::Fill(f) => self.resolve(f, scheme),
            Given::Uncertain => Fill::Unknown,
        })
    }

    /// The placeholders of layout and master that `ph` stands for.
    fn slots(&self, ph: Option<Placeholder>) -> Result<[Option<&Slot>; 2], ()> {
        match ph {
            Some(ph) => Ok([self.layout.on_layout(ph)?, self.master.on_master(ph)?]),
            None => Ok([None; 2]),
        }
    }

    /// The colour of text without one, and whether it comes from a style
    /// that goes before the style of a table.
    pub(in crate::document) fn letters(
        &self,
        place: &TextPlace<'_>,
        scheme: &Scheme,
    ) -> (Letters, bool) {
        let of_fill: fn(&Level) -> Option<&FillSpec> = |l| l.fill.as_ref();
        let of_line: fn(&Level) -> Option<&FillSpec> = |l| l.line.as_ref();
        let unknown = Letters {
            fill: Fill::Unknown,
            line: Fill::Unknown,
            halo: Fill::Unknown,
        };
        let Ok([layout, master]) = self.slots(place.ph) else {
            return (unknown, true);
        };
        let near = [
            Some(place.list),
            layout.map(|s| &s.list),
            master.map(|s| &s.list),
        ];
        let general = match place.ph.map(|p| p.family) {
            Some(Family::Title) => &self.master.title,
            Some(Family::Body) => &self.master.body,
            _ => &self.master.other,
        };
        let default = &self.presentation.default;
        let level = place.level.min(LEVELS - 1);
        let mut all = near.to_vec();
        all.extend([Some(general), Some(default)]);
        let around = |of| self.first(&all, level, of, scheme).unwrap_or(Fill::Clear);
        let (line, halo) = (around(of_line), around(|l| l.halo.as_ref()));
        let letters = |fill| Letters { fill, line, halo };
        if let Some(fill) = self.first(&near, level, of_fill, scheme) {
            return (letters(fill), true);
        }
        let text1 = match scheme.get("tx1") {
            Some(c) => Fill::Solid(*c),
            None => Fill::Unknown,
        };
        let below = |lists: &[Option<&ListStyle>]| {
            self.first(lists, level, of_fill, scheme).unwrap_or(text1)
        };
        let fill = if place.ph.is_some() {
            let fill = below(&[Some(general), Some(default)]);
            // Whether the font reference goes before the master's style
            // is not certain for a placeholder.
            place.font.map_or(fill, |f| f.either(fill))
        } else {
            // PowerPoint takes the default of the presentation, others
            // the master's style for other text.
            place
                .font
                .unwrap_or_else(|| below(&[Some(default)]).either(below(&[Some(general)])))
        };
        (letters(fill), place.font.is_some())
    }

    /// The fill a placeholder without one inherits.
    pub(in crate::document) fn shape_fill(
        &self,
        ph: Placeholder,
        theme: &Theme,
        scheme: &Scheme,
    ) -> Option<Fill> {
        let Ok(slots) = self.slots(Some(ph)) else {
            return Some(Fill::Unknown);
        };
        let f = slots.iter().flatten().find_map(|s| s.fill.as_ref())?;
        let fill = self.resolve(&f.fill, scheme);
        Some(match f.style {
            Some(i) => theme.style_fill(i, fill, scheme),
            None => fill,
        })
    }
}

impl FillSpec {
    /// The fill of text in a style, resolved once per shape and level.
    fn of_text(self) -> Self {
        match &self {
            FillSpec::Gradient(s) if s.iter().any(|c| c.ops.len() > MAX_STYLE_OPS) => {
                FillSpec::Other
            }
            _ => self,
        }
    }
}
