//! Text boxes of Word stories, as DrawingML shapes (`wps:wsp`) and in VML
//! (`v:shape`, ...): which fill lies under the text of each.
//!
//! Read in a pass of its own before the text of the story: the fill of a
//! VML shape may follow its text, and whether an unfilled box lies on the
//! plain page depends on everything else the story draws.

use std::collections::HashMap;

use super::names::named;
use super::{style_index, Fill, FillReader, FillSpec, Rgb, Scheme, Theme};
use crate::document::ooxml::hex_color;
use crate::document::xml::{Handler, Ns, Start};
use crate::document::Ctx;

/// VML shape types remembered per story (Word writes one for each kind of
/// shape it uses).
const MAX_TYPES: usize = 1024;

/// What lies under the text of a text box.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::document) struct TextBox {
    pub fill: Fill,
    /// The colour its style gives text without one (`a:fontRef`).
    pub font: Option<Fill>,
    /// The story draws something else, which may lie under the box.
    pub over_drawn: bool,
}

/// Elements whose children matter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tag {
    /// `wps:spPr`
    Props,
    /// `wpg:wgp` and the groups in it, and `wpg:grpSpPr`
    Group,
    GroupProps,
    /// `wps:style`
    Style,
    /// `a:fillRef` and `a:fontRef` in it
    FillRef,
    FontRef,
    Wps,
    Vml,
    VmlType,
    /// `v:background`, `wpc:bg`
    Backdrop,
    Fallback,
    /// `w:rPrChange`, ...
    Change,
    Other,
}

/// The fill of a VML shape as its attributes and `v:fill` give it.
#[derive(Debug, Clone, Copy, Default)]
struct VmlFill {
    on: Option<bool>,
    /// `Some(None)`: a colour that is not resolved.
    color: Option<Option<Rgb>>,
    opacity: Option<Option<f64>>,
    /// Filled with one colour.
    plain: Option<bool>,
}

impl VmlFill {
    fn read(&mut self, e: &Start<'_>) {
        let (on, color) = if e.local == "fill" {
            ("on", "color")
        } else {
            ("filled", "fillcolor")
        };
        if let Some(v) = e.attr(on) {
            let v = v.trim().to_ascii_lowercase();
            self.on = Some(!matches!(v.as_str(), "f" | "false" | "0"));
        }
        if let Some(v) = e.attr(color) {
            self.color = Some(vml_color(v));
        }
        if let Some(v) = e.attr("opacity") {
            self.opacity = Some(fraction(v));
        }
        if let Some(v) = e.attr("type").filter(|_| e.local == "fill") {
            self.plain = Some(v.trim().eq_ignore_ascii_case("solid"));
        }
    }

    /// This fill, with what `base` (its shape type) gives in addition.
    fn or(self, base: VmlFill) -> VmlFill {
        VmlFill {
            on: self.on.or(base.on),
            color: self.color.or(base.color),
            opacity: self.opacity.or(base.opacity),
            plain: self.plain.or(base.plain),
        }
    }

    fn resolve(self) -> Fill {
        if self.on == Some(false) {
            return Fill::Clear;
        }
        // VML shapes are filled white unless they say otherwise.
        let color = self.color.unwrap_or(Some((255, 255, 255)));
        match (self.plain, color, self.opacity.unwrap_or(Some(1.0))) {
            (None | Some(true), Some(c), Some(a)) => Fill::with_alpha(c, a),
            _ => Fill::Unknown,
        }
    }
}

/// A VML colour: `#rrggbb`, `#rgb` or a name, optionally followed by the
/// index it has in Word's palette (`#4f81bd [3204]`). Colours computed from
/// others (`fill darken(118)`) are not resolved.
fn vml_color(v: &str) -> Option<Rgb> {
    let v = match v.split_once('[') {
        Some((c, _)) => c.trim(),
        None => v.trim(),
    };
    if let Some(hex) = v.strip_prefix('#') {
        let short: Vec<u8> = hex
            .chars()
            .map_while(|c| c.to_digit(16).map(|d| d as u8 * 17))
            .take(4)
            .collect();
        return match short[..] {
            [r, g, b] if hex.len() == 3 => Some((r, g, b)),
            _ if hex.len() == 6 => hex_color(hex),
            _ => None,
        };
    }
    match v.to_ascii_lowercase().as_str() {
        "window" => Some((255, 255, 255)),
        "windowtext" => Some((0, 0, 0)),
        name => named(name),
    }
}

/// A VML fraction: `.5`, `50%` or `32768f` (of 65536).
fn fraction(v: &str) -> Option<f64> {
    let v = v.trim();
    let (number, unit) = if let Some(n) = v.strip_suffix('f') {
        (n, 65536.0)
    } else if let Some(n) = v.strip_suffix('%') {
        (n, 100.0)
    } else {
        (v, 1.0)
    };
    let n: f64 = number.trim().parse().ok()?;
    n.is_finite().then_some(n / unit)
}

/// The fill of the innermost group, or the one `above` further out
/// (`Fill::Unknown`: there is none).
pub(in crate::document) fn group_fill(groups: &[Fill], above: usize) -> Fill {
    let fill = groups.iter().rev().nth(above);
    fill.copied().unwrap_or(Fill::Unknown)
}

/// A shape being read.
#[derive(Debug, Default)]
struct Open {
    /// Its own fill (DrawingML).
    own: Option<Fill>,
    /// Theme style and the colour given to it.
    style: Option<u32>,
    style_color: Option<Fill>,
    font: Option<Fill>,
    vml: VmlFill,
    /// VML: `id` of a shape type, or the type a shape names.
    kind: Option<String>,
    /// Its text boxes (one, in a file an editor writes).
    boxes: Vec<usize>,
}

/// Reads the text boxes of a story, in the order of `w:txbxContent`.
pub(in crate::document) struct TextBoxScan<'a> {
    scheme: &'a Scheme,
    theme: &'a Theme,
    stack: Vec<Tag>,
    shapes: Vec<Open>,
    /// The fill of each group around, innermost last.
    groups: Vec<Fill>,
    types: HashMap<String, VmlFill>,
    /// The fill being read and the element it is in.
    fill: Option<(Tag, FillReader)>,
    /// The fill under each box and the colour of its text.
    boxes: Vec<(Fill, Option<Fill>)>,
    changes: usize,
    fallbacks: usize,
    /// Filled shapes outside and inside `mc:Fallback`, which repeats the
    /// shapes of its `mc:Choice`.
    filled: [usize; 2],
    /// Pictures, charts and objects.
    pictures: bool,
}

impl<'a> TextBoxScan<'a> {
    /// `drawn`: something may lie under the story as a whole.
    pub(in crate::document) fn new(scheme: &'a Scheme, theme: &'a Theme, drawn: bool) -> Self {
        Self {
            scheme,
            theme,
            stack: Vec::new(),
            shapes: Vec::new(),
            groups: Vec::new(),
            types: HashMap::new(),
            fill: None,
            boxes: Vec::new(),
            changes: 0,
            fallbacks: 0,
            filled: [0; 2],
            pictures: drawn,
        }
    }

    pub(in crate::document) fn finish(self) -> Vec<TextBox> {
        let Self {
            boxes,
            filled,
            pictures,
            ..
        } = self;
        boxes
            .into_iter()
            .map(|(fill, font)| {
                // A translucent box is one of the filled shapes itself.
                let own = usize::from(fill != Fill::Clear);
                TextBox {
                    fill,
                    font,
                    over_drawn: pictures || filled.iter().any(|n| *n > own),
                }
            })
            .collect()
    }

    fn tag(&self, e: &Start<'_>) -> Tag {
        match (e.ns, e.local) {
            (Ns::Wps, "wsp") => Tag::Wps,
            (Ns::Wps, "spPr") => Tag::Props,
            (Ns::Wps, "style") => Tag::Style,
            (Ns::Other, "wgp" | "grpSp") => Tag::Group,
            (Ns::Other, "grpSpPr") => Tag::GroupProps,
            (Ns::A, "fillRef") if self.stack.last() == Some(&Tag::Style) => Tag::FillRef,
            (Ns::A, "fontRef") if self.stack.last() == Some(&Tag::Style) => Tag::FontRef,
            (Ns::V, "shapetype") => Tag::VmlType,
            (Ns::V, "shape" | "rect" | "roundrect" | "oval" | "arc" | "curve" | "polyline") => {
                Tag::Vml
            }
            (Ns::V, "background") | (Ns::Other, "bg") => Tag::Backdrop,
            (Ns::Mc, "Fallback") => Tag::Fallback,
            (Ns::W, l) if l.ends_with("PrChange") => Tag::Change,
            _ => Tag::Other,
        }
    }

    /// A shape ended: its fill is known.
    fn end_shape(&mut self, vml: bool) {
        let Some(s) = self.shapes.pop() else { return };
        let fill = if vml {
            let base = s.kind.as_ref().and_then(|k| self.types.get(k)).copied();
            match base {
                // It may be one of those that were not kept.
                None if s.kind.is_some() && self.types.len() >= MAX_TYPES => Fill::Unknown,
                base => s.vml.or(base.unwrap_or_default()).resolve(),
            }
        } else {
            match (s.own, s.style) {
                (Some(f), _) => f,
                (None, Some(idx)) => {
                    let color = s.style_color.unwrap_or(Fill::Unknown);
                    self.theme.style_fill(idx, color, self.scheme)
                }
                (None, None) => Fill::Clear,
            }
        };
        if fill != Fill::Clear {
            self.filled[usize::from(self.fallbacks > 0)] += 1;
        }
        for i in s.boxes {
            if let Some(b) = self.boxes.get_mut(i) {
                *b = (fill, s.font);
            }
        }
    }
}

impl Handler for TextBoxScan<'_> {
    fn start(&mut self, e: &Start<'_>, _cx: &mut Ctx<'_>) {
        let tag = self.tag(e);
        let parent = self.stack.last().copied().unwrap_or(Tag::Other);
        self.stack.push(tag);
        // The reader of the text skips these as well.
        if tag == Tag::Change {
            self.changes += 1;
        }
        if self.changes > 0 {
            return;
        }
        if let Some((_, f)) = &mut self.fill {
            f.start(e);
        } else if matches!(
            parent,
            Tag::Props | Tag::GroupProps | Tag::FillRef | Tag::FontRef
        ) {
            self.fill = FillReader::open(e).map(|f| (parent, f));
        }
        match tag {
            Tag::Wps => self.shapes.push(Open::default()),
            Tag::Vml | Tag::VmlType => {
                let mut s = Open::default();
                s.vml.read(e);
                let name = if tag == Tag::Vml { "type" } else { "id" };
                s.kind = e
                    .attr(name)
                    .map(|v| v.trim().trim_start_matches('#').to_string());
                self.shapes.push(s);
            }
            Tag::FillRef => {
                if let Some(s) = self.shapes.last_mut() {
                    s.style = e.attr("idx").map(style_index);
                }
            }
            // Without a fill of its own it has none.
            Tag::Group => self.groups.push(Fill::Clear),
            Tag::Fallback => self.fallbacks += 1,
            _ => {}
        }
        match (e.ns, e.local) {
            (Ns::V, "fill") => match parent {
                Tag::Vml | Tag::VmlType => {
                    if let Some(s) = self.shapes.last_mut() {
                        s.vml.read(e);
                    }
                }
                // A page background that is not one colour.
                Tag::Backdrop => self.pictures = true,
                _ => {}
            },
            (Ns::V, "imagedata") | (Ns::W, "object") => self.pictures = true,
            (Ns::Other, "pic" | "chart" | "relIds" | "contentPart") => self.pictures = true,
            (Ns::A, l) if parent == Tag::Backdrop && l != "noFill" => self.pictures = true,
            (Ns::W, "txbxContent") => {
                let i = self.boxes.len();
                self.boxes.push((Fill::Unknown, None));
                if let Some(s) = self.shapes.last_mut() {
                    s.boxes.push(i);
                }
            }
            _ => {}
        }
    }

    fn end(&mut self, _: Ns, _: &str, _cx: &mut Ctx<'_>) {
        let tag = self.stack.pop().unwrap_or(Tag::Other);
        if self.changes > 0 {
            self.changes -= usize::from(tag == Tag::Change);
            return;
        }
        if self.fill.as_mut().is_some_and(|(_, f)| f.end()) {
            let read = self.fill.take().and_then(|(t, f)| Some((t, f.finish()?)));
            if let Some((place, spec)) = read {
                let above = usize::from(place == Tag::GroupProps);
                let fill = match (spec, place) {
                    (FillSpec::Group, Tag::Props | Tag::GroupProps) => {
                        group_fill(&self.groups, above)
                    }
                    (spec, _) => spec.resolve(self.scheme, Fill::Unknown),
                };
                match (place, self.groups.last_mut(), self.shapes.last_mut()) {
                    (Tag::GroupProps, Some(g), _) => *g = fill,
                    (Tag::Props, _, Some(s)) => s.own = Some(fill),
                    (Tag::FontRef, _, Some(s)) => s.font = Some(fill),
                    (Tag::FillRef, _, Some(s)) => s.style_color = Some(fill),
                    _ => {}
                }
            }
        }
        match tag {
            Tag::Wps => self.end_shape(false),
            Tag::Vml => self.end_shape(true),
            Tag::VmlType => {
                if let Some(s) = self.shapes.pop() {
                    if let (Some(id), true) = (s.kind, self.types.len() < MAX_TYPES) {
                        self.types.insert(id, s.vml);
                    }
                }
            }
            Tag::Group => {
                self.groups.pop();
            }
            Tag::Fallback => self.fallbacks -= 1,
            _ => {}
        }
    }

    fn text(&mut self, _: &str, _: &mut Ctx<'_>) {}
}
