//! DrawingML colours and fills (ECMA-376 Part 1, 20.1.2.3 and 20.1.8), as
//! far as the hidden-text check needs them: which plain colour a colour
//! element with its transforms gives, and whether two colours can be told
//! apart. What is not resolved exactly is [`Fill::Unknown`], never a
//! guess.

pub(super) mod inherit;
pub(super) mod names;
pub(super) mod table;
pub(super) mod textbox;
pub(super) mod word;

use std::collections::HashMap;

use super::ooxml::{hex_color, luminance};
use super::xml::{Handler, Ns, Start};
use super::Ctx;

pub(super) type Rgb = (u8, u8, u8);
/// Theme colours by scheme name (after the colour map).
pub(super) type Scheme = HashMap<String, Rgb>;

/// Colour transforms read on one colour. Editors write at most a handful.
const MAX_OPS: usize = 64;
/// Transforms on one colour of a theme style. The style is resolved again
/// for every shape that names it, so the bound is lower.
const MAX_STYLE_OPS: usize = 8;
/// Fill styles read from each list of a theme (Office writes three).
const MAX_STYLES: usize = 64;
/// Stops read of one gradient (PowerPoint's editor allows ten).
const MAX_STOPS: usize = 16;

/// The luminance difference below which two colours count as alike.
const CLOSE: f32 = 0.12;
/// Opacity from which a colour counts as opaque (88 %): what is below
/// changes its luminance by less than [`CLOSE`].
const OPAQUE: u8 = 225;
/// Opacity up to which text cannot be read on any background (12 %): even
/// black on white then differs by less than [`CLOSE`].
const FAINT: u8 = 30;

/// Levels of a channel (of 255) two readings of a colour may differ by and
/// still be the same colour, rounded differently.
const NEAR: u8 = 4;

/// A DrawingML fill as far as the text-colour check needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Fill {
    /// No fill: what is below shows through.
    Clear,
    Solid(Rgb),
    /// A translucent colour and its opacity (of 255, below [`OPAQUE`]).
    Veil(Rgb, u8),
    /// A gradient between similar colours: its darkest and lightest stop;
    /// or one of two colours, where it is not certain which is shown.
    Range(Rgb, Rgb),
    /// A pattern of this colour without a colour between: the share (of
    /// 255) it covers, or `None` for lines and other shapes.
    Lattice(Rgb, Option<u8>),
    /// Any other gradient, a picture, or a colour Shield does not resolve.
    Unknown,
}

impl Fill {
    /// One of two fills, where applications differ or it is not certain
    /// which applies: text is like it only if it is like both.
    pub(super) fn either(self, other: Fill) -> Fill {
        let near = |a: Rgb, b: Rgb| {
            a.0.abs_diff(b.0)
                .max(a.1.abs_diff(b.1))
                .max(a.2.abs_diff(b.2))
                <= NEAR
        };
        match (self, other) {
            (a, b) if a == b => a,
            (Fill::Solid(a), Fill::Solid(b)) if near(a, b) => self,
            (Fill::Veil(a, x), Fill::Veil(b, y)) if x == y && near(a, b) => self,
            (Fill::Solid(a), Fill::Solid(b)) if luminance(a) <= luminance(b) => Fill::Range(a, b),
            (Fill::Solid(a), Fill::Solid(b)) => Fill::Range(b, a),
            _ => Fill::Unknown,
        }
    }

    /// The darkest and lightest colour of both fills.
    fn widest(self, other: Fill) -> Fill {
        match (self.ends(), other.ends()) {
            (Some((a, b)), Some((c, d))) => {
                let low = if luminance(a) <= luminance(c) { a } else { c };
                let high = if luminance(b) >= luminance(d) { b } else { d };
                Fill::Solid(low).either(Fill::Solid(high))
            }
            _ => Fill::Unknown,
        }
    }

    /// The darkest and lightest colour of an opaque fill.
    fn ends(self) -> Option<(Rgb, Rgb)> {
        match self {
            Fill::Solid(c) => Some((c, c)),
            Fill::Range(a, b) => Some((a, b)),
            _ => None,
        }
    }

    /// `rgb` with opacity `alpha` (0 to 1).
    fn with_alpha(rgb: Rgb, alpha: f64) -> Self {
        // In 0..=255 by the clamp.
        match (alpha.clamp(0.0, 1.0) * 255.0).round() as u8 {
            0 => Fill::Clear,
            a if a < OPAQUE => Fill::Veil(rgb, a),
            _ => Fill::Solid(rgb),
        }
    }

    /// What is seen of this fill drawn over `below`.
    pub(super) fn over(self, below: Fill) -> Fill {
        match (self, below) {
            (Fill::Clear, _) => below,
            (Fill::Veil(c, a), Fill::Solid(b)) => Fill::Solid(blend(c, b, a)),
            (Fill::Veil(c, a), Fill::Range(x, y)) => Fill::Range(blend(c, x, a), blend(c, y, a)),
            // Between a pattern an application paints white, or nothing.
            (Fill::Lattice(c, share), Fill::Solid(b)) => {
                pattern(c, (255, 255, 255), share).widest(pattern(c, b, share))
            }
            (Fill::Veil(..) | Fill::Lattice(..), Fill::Clear) => self,
            (Fill::Veil(..) | Fill::Lattice(..), _) => Fill::Unknown,
            _ => self,
        }
    }
}

/// What the letters of a run are drawn with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Ink {
    pub fill: Fill,
    /// The outline of the letters.
    pub line: Fill,
    /// Drawn behind the letters.
    pub highlight: Fill,
    /// A shadow or glow around them.
    pub halo: Fill,
}

impl Ink {
    /// Letters and outline are not drawn, or too faint for any background.
    pub(super) fn transparent(self) -> bool {
        [self.fill, self.line]
            .iter()
            .all(|f| matches!(f, Fill::Clear | Fill::Veil(_, 0..=FAINT)))
    }

    /// The highlight covers what is under the run.
    pub(super) fn covered(self) -> bool {
        !matches!(self.highlight, Fill::Clear | Fill::Veil(..))
    }

    /// Whether the shadow or glow may make the letters readable on `under`
    /// (how much of it is seen depends on its size and blur, which are not
    /// looked at).
    pub(super) fn haloed(self, under: Fill) -> bool {
        match self.halo {
            Fill::Clear | Fill::Veil(_, 0..=FAINT) => false,
            f => !coloured_like(f.over(under), under),
        }
    }

    /// Whether nothing of the run can be told from its highlight, or from
    /// `under` where it has none.
    pub(super) fn vanishes_on(self, under: Fill) -> bool {
        let under = self.highlight.over(under);
        [self.fill, self.line].iter().all(|f| match f {
            Fill::Clear => true,
            f => coloured_like(f.over(under), under),
        })
    }
}

/// A pattern of `ink` on `paper`: a fine one that covers a known share (of
/// 255) is seen as the mixture, of any other text is like it only if it is
/// like both colours.
fn pattern(ink: Rgb, paper: Rgb, share: Option<u8>) -> Fill {
    match share {
        Some(a) => Fill::Solid(blend(ink, paper, a)),
        None => Fill::Solid(ink).either(Fill::Solid(paper)),
    }
}

/// The share of 255 a pattern `pct5` to `pct95` covers.
fn coverage(name: &str) -> Option<u8> {
    let tenths = match name.strip_prefix("pct")? {
        "12" => 125,
        "37" => 375,
        "62" => 625,
        "87" => 875,
        n => n.parse::<u32>().ok().filter(|n| (5..=95).contains(n))? * 10,
    };
    u8::try_from(tenths * 255 / 1000).ok()
}

/// `c` with opacity `a` over `below`, in sRGB values (as Office and
/// browsers blend).
fn blend(c: Rgb, below: Rgb, a: u8) -> Rgb {
    let a = u32::from(a);
    let mix = |c: u8, b: u8| ((u32::from(c) * a + u32::from(b) * (255 - a) + 127) / 255) as u8;
    (mix(c.0, below.0), mix(c.1, below.1), mix(c.2, below.2))
}

/// Whether text of colour `text` disappears on `under`: the two differ by
/// less than [`CLOSE`] in luminance (weighted sRGB values, 0 to 1; about 31 of
/// 255 levels of grey), and not clearly in hue (red on dark blue, which the
/// reader tells apart).
pub(super) fn coloured_like(text: Fill, under: Fill) -> bool {
    // All of a gradient has to be close to the other colour.
    if let Fill::Range(a, b) = text {
        return coloured_like(Fill::Solid(a), under) && coloured_like(Fill::Solid(b), under);
    }
    if let Fill::Range(a, b) = under {
        return coloured_like(text, Fill::Solid(a)) && coloured_like(text, Fill::Solid(b));
    }
    match (text, under) {
        (Fill::Solid(a), Fill::Solid(b)) => {
            (luminance(a) - luminance(b)).abs() < CLOSE && !hues_differ(a, b)
        }
        _ => false,
    }
}

/// Two colours of similar luminance that a reader still tells apart: one
/// is much redder, or both are saturated with opposite hues. Never true
/// when one of them is white, a light grey or black, or when both are near
/// grey.
fn hues_differ(a: Rgb, b: Rgb) -> bool {
    // Red and blue relative to the luminance (as in video colour
    // difference signals), in 0..=255 units.
    let chroma = |c: Rgb| {
        let y = luminance(c) * 255.0;
        (f32::from(c.0) - y, f32::from(c.2) - y, y)
    };
    let (a, b) = (chroma(a), chroma(b));
    let strength = |c: (f32, f32, f32)| c.0.hypot(c.1);
    // A bright tint on light grey is as faint as on white.
    if [a, b].iter().any(|c| strength(*c) < 30.0 && c.2 > 200.0) {
        return false;
    }
    (a.0 - b.0).abs() > 120.0
        || (strength(a) >= 80.0 && strength(b) >= 80.0 && a.0 * b.0 + a.1 * b.1 < 0.0)
}

/// A colour while its transforms are applied, in the model the last one
/// worked in (components 0 to 1, hue in degrees).
#[derive(Debug, Clone, Copy)]
enum Model {
    /// sRGB values.
    Rgb([f64; 3]),
    /// Linear light.
    Linear([f64; 3]),
    /// Hue, saturation, lightness of the sRGB values.
    Hsl([f64; 3]),
}

fn to_linear(v: f64) -> f64 {
    if v <= 0.040_45 {
        v / 12.92
    } else {
        ((v + 0.055) / 1.055).powf(2.4)
    }
}

fn from_linear(v: f64) -> f64 {
    if v <= 0.003_130_8 {
        v * 12.92
    } else {
        1.055 * v.powf(1.0 / 2.4) - 0.055
    }
}

impl Model {
    fn new((r, g, b): Rgb) -> Self {
        Model::Rgb([r, g, b].map(|v| f64::from(v) / 255.0))
    }

    fn rgb(self) -> [f64; 3] {
        match self {
            Model::Rgb(c) => c,
            Model::Linear(c) => c.map(from_linear),
            Model::Hsl([h, s, l]) => {
                let chroma = s * (1.0 - (2.0 * l - 1.0).abs());
                // Hexcone formula: channel n lies at 0, 8 and 4 of 12.
                let f = |n: f64| {
                    let k = (n + h / 30.0).rem_euclid(12.0);
                    l - chroma / 2.0 * (k - 3.0).min(9.0 - k).clamp(-1.0, 1.0)
                };
                // Saturation beyond 1 ends at the limits of the channels.
                [f(0.0), f(8.0), f(4.0)].map(|v| v.clamp(0.0, 1.0))
            }
        }
    }

    fn linear(self) -> [f64; 3] {
        match self {
            Model::Linear(c) => c,
            other => other.rgb().map(to_linear),
        }
    }

    fn hsl(self) -> [f64; 3] {
        if let Model::Hsl(c) = self {
            return c;
        }
        let [r, g, b] = self.rgb();
        let (max, min) = (r.max(g).max(b), r.min(g).min(b));
        let (l, d) = ((max + min) / 2.0, max - min);
        if d < 1e-9 {
            return [0.0, 0.0, l];
        }
        let h = if max == r {
            (g - b) / d
        } else if max == g {
            (b - r) / d + 2.0
        } else {
            (r - g) / d + 4.0
        };
        let s = d / (1.0 - (2.0 * l - 1.0).abs());
        [(h * 60.0).rem_euclid(360.0), s.min(1.0), l]
    }

    fn to_rgb8(self) -> Rgb {
        // Clamped to 0..=255 first.
        let [r, g, b] = self
            .rgb()
            .map(|v| (v * 255.0).round().clamp(0.0, 255.0) as u8);
        (r, g, b)
    }
}

/// The applications whose arithmetic is followed where the standard leaves
/// it open and they differ.
///
/// Word and PowerPoint as measured by the docx4j project (its published
/// colour probes, read back from the PDF files of both), LibreOffice by its
/// source. Both agree on `tint`, `shade`, `inv`, `gamma`, `invGamma` and the
/// channel transforms (in linear light), on `gray` (weights applied to the
/// sRGB values) and on `comp`. They differ on saturation only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reader {
    /// Saturation is not limited to 0..1, and a grey that gets one
    /// becomes a shade of orange (measured for one light grey).
    Office,
    /// Saturation is limited; a grey that gets one becomes a shade of red.
    LibreOffice,
}

/// The hue Office gives a grey.
const OFFICE_GREY_HUE: f64 = 40.0;

/// The transforms of a colour (20.1.2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpKind {
    Tint,
    Shade,
    Hue,
    HueMod,
    HueOff,
    Sat,
    SatMod,
    SatOff,
    Lum,
    LumMod,
    LumOff,
    Comp,
    Inv,
    Gray,
    Gamma,
    InvGamma,
    /// The value of a channel (0 red, 1 green, 2 blue), in linear light.
    Channel(usize),
    ChannelMod(usize),
    ChannelOff(usize),
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Op {
    kind: OpKind,
    /// A fraction (1.0 = 100 %) or degrees.
    v: f64,
}

/// A percentage: thousandths of a percent, or the strict form (`50%`).
fn percent(v: &str) -> Option<f64> {
    let v = v.trim();
    let n = match v.strip_suffix('%') {
        Some(p) => p.parse::<f64>().ok()? / 100.0,
        None => v.parse::<f64>().ok()? / 100_000.0,
    };
    (n.is_finite() && n.abs() <= 1e4).then_some(n)
}

/// An angle in 60000ths of a degree.
fn degrees(v: &str) -> Option<f64> {
    let n = v.trim().parse::<f64>().ok()? / 60_000.0;
    (n.is_finite() && n.abs() <= 1e6).then_some(n)
}

impl Op {
    fn parse(e: &Start<'_>) -> Option<Self> {
        use OpKind as K;
        let kind = match e.local {
            "tint" => K::Tint,
            "shade" => K::Shade,
            "hue" => K::Hue,
            "hueMod" => K::HueMod,
            "hueOff" => K::HueOff,
            "sat" => K::Sat,
            "satMod" => K::SatMod,
            "satOff" => K::SatOff,
            "lum" => K::Lum,
            "lumMod" => K::LumMod,
            "lumOff" => K::LumOff,
            "comp" => K::Comp,
            "inv" => K::Inv,
            "gray" => K::Gray,
            "gamma" => K::Gamma,
            "invGamma" => K::InvGamma,
            "red" => K::Channel(0),
            "redMod" => K::ChannelMod(0),
            "redOff" => K::ChannelOff(0),
            "green" => K::Channel(1),
            "greenMod" => K::ChannelMod(1),
            "greenOff" => K::ChannelOff(1),
            "blue" => K::Channel(2),
            "blueMod" => K::ChannelMod(2),
            "blueOff" => K::ChannelOff(2),
            _ => return None,
        };
        let v = match kind {
            K::Comp | K::Inv | K::Gray | K::Gamma | K::InvGamma => 0.0,
            K::Hue | K::HueOff => degrees(e.attr("val")?)?,
            _ => percent(e.attr("val")?)?,
        };
        let valid = match kind {
            K::Tint | K::Shade => (0.0..=1.0).contains(&v),
            K::HueMod | K::SatMod | K::LumMod | K::ChannelMod(_) => v >= 0.0,
            _ => true,
        };
        valid.then_some(Self { kind, v })
    }

    /// Whether applications apply it differently.
    fn varies(self) -> bool {
        matches!(self.kind, OpKind::Sat | OpKind::SatMod | OpKind::SatOff)
    }

    fn apply(self, c: Model, reader: Reader) -> Model {
        use OpKind as K;
        let v = self.v;
        match self.kind {
            // `v` of the colour, the rest white / black, in linear light.
            K::Tint => Model::Linear(c.linear().map(|x| x * v + (1.0 - v))),
            K::Shade => Model::Linear(c.linear().map(|x| x * v)),
            K::Hue | K::HueMod | K::HueOff | K::Comp => {
                let [h, s, l] = c.hsl();
                let h = match self.kind {
                    K::Hue => v,
                    K::HueMod => h * v,
                    K::HueOff => h + v,
                    _ => h + 180.0,
                };
                Model::Hsl([h.rem_euclid(360.0), s, l])
            }
            K::Sat | K::SatMod | K::SatOff => {
                let [h, s, l] = c.hsl();
                let to = match self.kind {
                    K::Sat => v,
                    K::SatMod => s * v,
                    _ => s + v,
                }
                .clamp(-1e3, 1e3);
                match reader {
                    Reader::Office if s < 1e-9 => Model::Hsl([OFFICE_GREY_HUE, to, l]),
                    Reader::Office => Model::Hsl([h, to, l]),
                    Reader::LibreOffice => Model::Hsl([h, to.clamp(0.0, 1.0), l]),
                }
            }
            K::Lum | K::LumMod | K::LumOff => {
                let [h, s, l] = c.hsl();
                let l = match self.kind {
                    K::Lum => v,
                    K::LumMod => l * v,
                    _ => l + v,
                }
                .clamp(0.0, 1.0);
                // Black and white stay grey if the lightness changes again.
                let s = if l <= 0.0 || l >= 1.0 { 0.0 } else { s };
                Model::Hsl([h, s, l])
            }
            K::Inv => Model::Linear(c.linear().map(|x| 1.0 - x)),
            K::Gray => {
                let [r, g, b] = c.rgb();
                Model::Rgb([0.2126 * r + 0.7152 * g + 0.0722 * b; 3])
            }
            // The sRGB transfer function, or its inverse, once more.
            K::Gamma => Model::Linear(c.linear().map(from_linear)),
            K::InvGamma => Model::Linear(c.linear().map(to_linear)),
            K::Channel(i) | K::ChannelMod(i) | K::ChannelOff(i) => {
                let mut c = c.linear();
                c[i] = match self.kind {
                    K::Channel(_) => v,
                    K::ChannelMod(_) => c[i] * v,
                    _ => c[i] + v,
                }
                .clamp(0.0, 1.0);
                Model::Linear(c)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Base {
    Rgb(Rgb),
    Scheme(String),
    Unknown,
}

/// A colour as written: the base colour and its transforms, in document
/// order.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct ColorSpec {
    base: Base,
    ops: Vec<Op>,
    /// Opacity, 0 to 1 (`a:alpha` and its variants).
    alpha: f64,
}

/// The DrawingML colour elements (also under their Word 2010 names).
fn is_color(e: &Start<'_>) -> bool {
    matches!(e.ns, Ns::A | Ns::W14)
        && matches!(
            e.local,
            "srgbClr" | "sysClr" | "schemeClr" | "prstClr" | "scrgbClr" | "hslClr"
        )
}

/// A system colour as Windows has it by default. Applications take the
/// colour of the system they run on, not the one stored by the last
/// (`lastClr`), which is used for names without an agreed colour.
fn system_color(e: &Start<'_>) -> Option<Rgb> {
    match e.attr("val").map(str::trim) {
        Some("window" | "highlightText") => Some((255, 255, 255)),
        Some("windowText" | "btnText" | "menuText" | "captionText" | "infoText") => Some((0, 0, 0)),
        _ => e.attr("lastClr").and_then(hex_color),
    }
}

impl ColorSpec {
    fn parse(e: &Start<'_>) -> Self {
        let pc = |k: &str| {
            e.attr(k)
                .and_then(percent)
                .filter(|v| (0.0..=1.0).contains(v))
        };
        let base = match e.local {
            "srgbClr" => e.attr("val").and_then(hex_color).map(Base::Rgb),
            "sysClr" => system_color(e).map(Base::Rgb),
            // Scheme names are short; a longer one names nothing.
            "schemeClr" => e
                .attr("val")
                .filter(|v| v.len() <= 16)
                .map(|v| Base::Scheme(v.to_string())),
            "prstClr" => e.attr("val").and_then(names::preset).map(Base::Rgb),
            "scrgbClr" => (|| Some([pc("r")?, pc("g")?, pc("b")?]))()
                .map(|c| Base::Rgb(Model::Linear(c).to_rgb8())),
            "hslClr" => (|| Some([e.attr("hue").and_then(degrees)?, pc("sat")?, pc("lum")?]))()
                .map(|c| Base::Rgb(Model::Hsl(c).to_rgb8())),
            _ => None,
        };
        Self {
            base: base.unwrap_or(Base::Unknown),
            ops: Vec::new(),
            alpha: 1.0,
        }
    }

    /// A child element of the colour.
    fn child(&mut self, e: &Start<'_>) {
        if !matches!(e.ns, Ns::A | Ns::W14) {
            return;
        }
        if matches!(e.local, "alpha" | "alphaMod" | "alphaOff") {
            let Some(v) = e.attr("val").and_then(percent) else {
                self.base = Base::Unknown;
                return;
            };
            // Word's `w14:alpha` is the transparency.
            let v = if e.ns == Ns::W14 { 1.0 - v } else { v };
            self.alpha = match e.local {
                "alpha" => v,
                "alphaMod" => self.alpha * v,
                _ => self.alpha + v,
            }
            .clamp(0.0, 1.0);
            return;
        }
        match Op::parse(e) {
            Some(op) if self.ops.len() < MAX_OPS => self.ops.push(op),
            _ => self.base = Base::Unknown,
        }
    }

    /// Estimated bytes held.
    fn held(&self) -> usize {
        128 + self.ops.len() * size_of::<Op>()
    }

    /// The colour with theme colours `scheme`; `ph` stands for the
    /// placeholder colour of a theme style ([`Fill::Unknown`] elsewhere).
    fn resolve(&self, scheme: &Scheme, ph: Fill) -> Fill {
        if let Fill::Range(a, b) = ph {
            let [a, b] = [a, b].map(|c| self.resolve(scheme, Fill::Solid(c)));
            return a.either(b);
        }
        let office = self.resolve_as(Reader::Office, scheme, ph);
        if !self.ops.iter().any(|op| op.varies()) {
            return office;
        }
        office.either(self.resolve_as(Reader::LibreOffice, scheme, ph))
    }

    fn resolve_as(&self, reader: Reader, scheme: &Scheme, ph: Fill) -> Fill {
        let mut alpha = self.alpha;
        let rgb = match &self.base {
            Base::Rgb(c) => *c,
            Base::Scheme(n) if n == "phClr" => match ph {
                Fill::Clear => return Fill::Clear,
                Fill::Solid(c) => c,
                Fill::Veil(c, a) => {
                    alpha *= f64::from(a) / 255.0;
                    c
                }
                _ => return Fill::Unknown,
            },
            Base::Scheme(n) => match scheme.get(n) {
                Some(c) => *c,
                None => return Fill::Unknown,
            },
            Base::Unknown => return Fill::Unknown,
        };
        if self.ops.is_empty() {
            return Fill::with_alpha(rgb, alpha);
        }
        let c = self
            .ops
            .iter()
            .fold(Model::new(rgb), |c, op| op.apply(c, reader));
        Fill::with_alpha(c.to_rgb8(), alpha)
    }
}

/// A fill as written, before the theme is known.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum FillSpec {
    Clear,
    Color(ColorSpec),
    Gradient(Vec<ColorSpec>),
    /// Foreground and background, and the share the foreground covers.
    Pattern(Box<[ColorSpec; 2]>, Option<u8>),
    /// The fill of the group the shape is in.
    Group,
    /// A picture.
    Other,
}

impl FillSpec {
    /// See [`ColorSpec::resolve`].
    pub(super) fn resolve(&self, scheme: &Scheme, ph: Fill) -> Fill {
        match self {
            FillSpec::Clear => Fill::Clear,
            FillSpec::Color(c) => c.resolve(scheme, ph),
            FillSpec::Gradient(stops) => gradient(stops, scheme, ph),
            FillSpec::Pattern(colors, share) => {
                let [ink, paper] = colors.each_ref().map(|c| c.resolve(scheme, ph).ends());
                let (Some(ink), Some(paper)) = (ink, paper) else {
                    return Fill::Unknown;
                };
                pattern(ink.0, paper.0, *share).widest(pattern(ink.1, paper.1, *share))
            }
            FillSpec::Group | FillSpec::Other => Fill::Unknown,
        }
    }

    /// The fill as part of a style that is resolved once per use.
    fn bounded(self) -> Self {
        match self {
            FillSpec::Color(c) if c.ops.len() > MAX_STYLE_OPS => FillSpec::Other,
            FillSpec::Gradient(s) if s.iter().any(|c| c.ops.len() > MAX_STYLE_OPS) => {
                FillSpec::Other
            }
            FillSpec::Pattern(c, _) if c.iter().any(|c| c.ops.len() > MAX_STYLE_OPS) => {
                FillSpec::Other
            }
            other => other,
        }
    }

    /// Estimated bytes held.
    pub(super) fn held(&self) -> usize {
        match self {
            FillSpec::Color(c) => c.held(),
            FillSpec::Pattern(c, _) => 64 + c.iter().map(ColorSpec::held).sum::<usize>(),
            FillSpec::Gradient(s) => 64 + s.iter().map(ColorSpec::held).sum::<usize>(),
            _ => 64,
        }
    }
}

/// A gradient between colours a reader does not tell apart by hue, as the
/// range of its stops. One translucent or unresolved stop leaves it
/// unknown (what is below shows through a fading gradient), unless all of
/// them are fully transparent.
fn gradient(stops: &[ColorSpec], scheme: &Scheme, ph: Fill) -> Fill {
    let mut range: Option<(Rgb, Rgb)> = None;
    let fills: Vec<Fill> = stops.iter().map(|s| s.resolve(scheme, ph)).collect();
    if !fills.is_empty() && fills.iter().all(|f| *f == Fill::Clear) {
        return Fill::Clear;
    }
    for f in fills {
        let Fill::Solid(c) = f else {
            return Fill::Unknown;
        };
        range = Some(match range {
            None => (c, c),
            Some((lo, hi)) if hues_differ(lo, c) || hues_differ(hi, c) => return Fill::Unknown,
            Some((lo, hi)) if luminance(c) < luminance(lo) => (c, hi),
            Some((lo, hi)) if luminance(c) > luminance(hi) => (lo, c),
            Some(same) => same,
        });
    }
    range.map_or(Fill::Unknown, |(lo, hi)| Fill::Range(lo, hi))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FillKind {
    Clear,
    /// `a:solidFill`, or a colour element where a reference takes one.
    Color,
    Gradient,
    Pattern,
    Group,
    Other,
}

/// Reads one fill element (or one colour element that stands for a fill,
/// as in `p:bgRef`) from the events between its start and its end.
#[derive(Debug)]
pub(super) struct FillReader {
    kind: FillKind,
    /// Elements open, the fill itself included.
    depth: usize,
    /// The colour being read and the depth of its element.
    open: Option<(usize, ColorSpec)>,
    /// The colours read: the last one of a solid fill, the stops of a
    /// gradient (one more than the limit at most).
    colors: Vec<ColorSpec>,
    /// Foreground and background of a pattern, the one being read, and the
    /// share the foreground covers.
    pair: [Option<ColorSpec>; 2],
    paper: bool,
    share: Option<u8>,
}

impl FillReader {
    /// A reader for the element `e`, if it is a fill or a colour.
    pub(super) fn open(e: &Start<'_>) -> Option<Self> {
        let kind = match (e.ns, e.local) {
            (Ns::A | Ns::W14, "noFill") => FillKind::Clear,
            (Ns::A | Ns::W14, "solidFill") => FillKind::Color,
            (Ns::A | Ns::W14, "gradFill") => FillKind::Gradient,
            (Ns::A, "pattFill") => FillKind::Pattern,
            (Ns::A, "grpFill") => FillKind::Group,
            (Ns::A, "blipFill") => FillKind::Other,
            _ if is_color(e) => FillKind::Color,
            _ => return None,
        };
        let mut r = Self {
            kind,
            depth: 0,
            open: None,
            colors: Vec::new(),
            pair: [None, None],
            paper: false,
            share: e.attr("prst").and_then(coverage),
        };
        r.start(e);
        Some(r)
    }

    /// An element start inside the fill.
    pub(super) fn start(&mut self, e: &Start<'_>) {
        self.depth += 1;
        if matches!(
            self.kind,
            FillKind::Clear | FillKind::Group | FillKind::Other
        ) {
            return;
        }
        if self.depth == 2 {
            self.paper = e.local == "bgClr";
        }
        match &mut self.open {
            Some((d, c)) => {
                if self.depth == *d + 1 {
                    c.child(e);
                }
            }
            None if is_color(e) => self.open = Some((self.depth, ColorSpec::parse(e))),
            None => {}
        }
    }

    /// An element end. `true` when the fill itself ended.
    pub(super) fn end(&mut self) -> bool {
        if self.open.as_ref().is_some_and(|(d, _)| *d == self.depth) {
            let read = self.open.take().map(|(_, c)| c);
            if self.kind == FillKind::Pattern {
                self.pair[usize::from(self.paper)] = read;
                self.depth -= 1;
                return false;
            }
            if self.kind == FillKind::Color {
                self.colors.clear();
            }
            if self.colors.len() <= MAX_STOPS {
                self.colors.extend(read);
            }
        }
        self.depth = self.depth.saturating_sub(1);
        self.depth == 0
    }

    /// The fill read (`None`: a solid fill that names no colour).
    pub(super) fn finish(mut self) -> Option<FillSpec> {
        match self.kind {
            FillKind::Clear => Some(FillSpec::Clear),
            FillKind::Color => self.colors.pop().map(FillSpec::Color),
            FillKind::Gradient if self.colors.len() > MAX_STOPS => Some(FillSpec::Other),
            FillKind::Gradient => Some(FillSpec::Gradient(self.colors)),
            FillKind::Pattern => Some(match self.pair {
                [Some(ink), Some(paper)] => FillSpec::Pattern(Box::new([ink, paper]), self.share),
                _ => FillSpec::Other,
            }),
            FillKind::Group => Some(FillSpec::Group),
            FillKind::Other => Some(FillSpec::Other),
        }
    }
}

/// What the colour check needs of a theme part (or theme override): its
/// colours by name and its fill styles.
#[derive(Debug, Default)]
pub(super) struct Theme {
    pub colors: Scheme,
    /// `a:fillStyleLst`: styles 1 and up.
    fills: Vec<FillSpec>,
    /// `a:bgFillStyleLst`: styles 1001 and up.
    bg_fills: Vec<FillSpec>,
}

impl Theme {
    /// The fill of style `idx` (an `idx` attribute of `a:fillRef` or
    /// `p:bgRef`) with placeholder colour `ph`.
    pub(super) fn style_fill(&self, idx: u32, ph: Fill, scheme: &Scheme) -> Fill {
        let spec = match idx {
            0 | 1000 => return Fill::Clear,
            1..=999 => self.fills.get(idx as usize - 1),
            // The first background style of every Office theme is the
            // plain colour.
            1001 if self.bg_fills.is_empty() => return ph,
            _ => self.bg_fills.get(idx as usize - 1001),
        };
        spec.map_or(Fill::Unknown, |s| s.resolve(scheme, ph))
    }

    /// This theme with what `over` (a theme override) defines in its place.
    pub(super) fn overridden(&self, over: &Theme) -> Theme {
        let pick = |a: &Vec<FillSpec>, b: &Vec<FillSpec>| if b.is_empty() { a } else { b }.clone();
        Theme {
            colors: if over.colors.is_empty() {
                &self.colors
            } else {
                &over.colors
            }
            .clone(),
            fills: pick(&self.fills, &over.fills),
            bg_fills: pick(&self.bg_fills, &over.bg_fills),
        }
    }

    /// Estimated bytes held.
    pub(super) fn held(&self) -> usize {
        self.colors.len() * 64
            + self
                .fills
                .iter()
                .chain(&self.bg_fills)
                .map(FillSpec::held)
                .sum::<usize>()
    }
}

/// The number of an `idx` attribute; one that is none names no style.
pub(super) fn style_index(v: &str) -> u32 {
    v.trim().parse().unwrap_or(u32::MAX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StyleList {
    Fills,
    BgFills,
}

/// Reads a theme part into a [`Theme`].
#[derive(Debug, Default)]
pub(super) struct ThemeScan {
    pub theme: Theme,
    /// Scheme colour being read.
    color: Option<String>,
    list: Option<StyleList>,
    /// The list holds something that is no fill: the numbers of its
    /// styles are not certain.
    broken: bool,
    /// The fill or colour being read.
    reader: Option<FillReader>,
}

impl Handler for ThemeScan {
    fn start(&mut self, e: &Start<'_>, _cx: &mut Ctx<'_>) {
        if let Some(r) = &mut self.reader {
            r.start(e);
            return;
        }
        match (e.ns, e.local) {
            (Ns::A, "fillStyleLst") => self.list = Some(StyleList::Fills),
            (Ns::A, "bgFillStyleLst") => self.list = Some(StyleList::BgFills),
            (
                Ns::A,
                "dk1" | "lt1" | "dk2" | "lt2" | "accent1" | "accent2" | "accent3" | "accent4"
                | "accent5" | "accent6" | "hlink" | "folHlink",
            ) if self.list.is_none() => self.color = Some(e.local.to_string()),
            _ if self.list.is_some() || self.color.is_some() => {
                self.reader = FillReader::open(e);
                self.broken |= self.list.is_some() && self.reader.is_none();
            }
            _ => {}
        }
    }

    fn end(&mut self, ns: Ns, local: &str, _cx: &mut Ctx<'_>) {
        if let Some(r) = &mut self.reader {
            if !r.end() {
                return;
            }
            let spec = self.reader.take().and_then(FillReader::finish);
            if let Some(list) = self.list {
                let list = match list {
                    StyleList::Fills => &mut self.theme.fills,
                    StyleList::BgFills => &mut self.theme.bg_fills,
                };
                if list.len() < MAX_STYLES {
                    list.push(spec.map_or(FillSpec::Other, FillSpec::bounded));
                }
            } else if let (Some(name), Some(spec)) = (self.color.take(), spec) {
                // The first colour scheme is the theme's; others are
                // alternatives it carries along.
                if let Fill::Solid(c) = spec.resolve(&Scheme::new(), Fill::Unknown) {
                    self.theme.colors.entry(name).or_insert(c);
                }
            }
            return;
        }
        match (ns, local) {
            (Ns::A, "fillStyleLst" | "bgFillStyleLst") => {
                let list = match self.list.take() {
                    Some(StyleList::Fills) => &mut self.theme.fills,
                    Some(StyleList::BgFills) => &mut self.theme.bg_fills,
                    None => return,
                };
                if std::mem::take(&mut self.broken) {
                    *list = vec![FillSpec::Other];
                }
            }
            (Ns::A, l) if self.color.as_deref() == Some(l) => self.color = None,
            _ => {}
        }
    }

    fn text(&mut self, _: &str, _: &mut Ctx<'_>) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn color(base: &str, ops: &[(OpKind, f64)]) -> Fill {
        let spec = ColorSpec {
            base: Base::Rgb(hex_color(base).expect("hex")),
            ops: ops.iter().map(|&(kind, v)| Op { kind, v }).collect(),
            alpha: 1.0,
        };
        spec.resolve(&Scheme::new(), Fill::Unknown)
    }

    fn near(base: &str, ops: &[(OpKind, f64)], want: &str) {
        let Fill::Solid(got) = color(base, ops) else {
            panic!("{base} {ops:?} unresolved");
        };
        let want = hex_color(want).expect("hex");
        let d = |a: u8, b: u8| a.abs_diff(b);
        assert!(
            d(got.0, want.0) <= 1 && d(got.1, want.1) <= 1 && d(got.2, want.2) <= 1,
            "{base} {ops:?}: {got:02X?}, PowerPoint shows {want:02X?}"
        );
    }

    /// The variants of the Office theme colours in PowerPoint's palette
    /// ("Lighter 80%", "Darker 25%", ...), as PowerPoint shows them.
    #[test]
    fn palette_variants_match_powerpoint() {
        use OpKind::{LumMod, LumOff};
        let lighter = |p: f64| vec![(LumMod, 1.0 - p), (LumOff, p)];
        let darker = |p: f64| vec![(LumMod, 1.0 - p)];
        for (base, want) in [
            ("4472C4", ["DAE3F3", "B4C7E7", "8FAADC", "2F5597", "203864"]),
            ("ED7D31", ["FBE5D6", "F8CBAD", "F4B183", "C55A11", "843C0C"]),
            ("FFC000", ["FFF2CC", "FFE699", "FFD966", "BF9000", "7F6000"]),
            ("5B9BD5", ["DEEBF7", "BDD7EE", "9DC3E6", "2E75B6", "1F4E79"]),
            ("70AD47", ["E2F0D9", "C5E0B4", "A9D18E", "548235", "385723"]),
            ("44546A", ["D6DCE5", "ADB9CA", "8497B0", "333F50", "222A35"]),
        ] {
            near(base, &lighter(0.80), want[0]);
            near(base, &lighter(0.60), want[1]);
            near(base, &lighter(0.40), want[2]);
            near(base, &darker(0.25), want[3]);
            near(base, &darker(0.50), want[4]);
        }
        for (p, want) in [(0.05, "F2F2F2"), (0.15, "D9D9D9"), (0.5, "7F7F7F")] {
            near("FFFFFF", &darker(p), want);
        }
        for (p, want) in [(0.5, "7F7F7F"), (0.35, "595959"), (0.15, "262626")] {
            near("000000", &lighter(p), want);
        }
    }

    /// Table bands (accent tints of 40 % and 20 %) and the outline of a
    /// default shape (accent 1, shade 50 %), as PowerPoint shows them.
    #[test]
    fn tints_and_shades_match_powerpoint() {
        for (base, band, whole) in [
            ("4472C4", "CFD5EA", "E9EBF5"),
            ("5B9BD5", "D2DEEF", "EAEFF7"),
            ("4F81BD", "D0D8E8", "E9EDF4"),
        ] {
            near(base, &[(OpKind::Tint, 0.4)], band);
            near(base, &[(OpKind::Tint, 0.2)], whole);
        }
        near("4472C4", &[(OpKind::Shade, 0.5)], "2F528F");
        near("5B9BD5", &[(OpKind::Shade, 0.5)], "41719C");
    }

    #[test]
    fn other_transforms() {
        use OpKind as K;
        // The examples of the standard: the complement of red is cyan.
        near("FF0000", &[(K::Comp, 0.0)], "00FFFF");
        near("FF0000", &[(K::Inv, 0.0)], "00FFFF");
        near("FF0000", &[(K::HueOff, 120.0)], "00FF00");
        near("00FF00", &[(K::HueMod, 0.5)], "FFFF00");
        near("4472C4", &[(K::Hue, 0.0)], "C44444");
        near("4472C4", &[(K::Sat, 0.0)], "848484");
        near("4472C4", &[(K::SatMod, 0.0)], "848484");
        near("4472C4", &[(K::SatOff, -0.2)], "5D79AB");
        near("4472C4", &[(K::Lum, 1.0)], "FFFFFF");
        near("808080", &[(K::Gray, 0.0)], "808080");
        // Order matters.
        near("FFFFFF", &[(K::LumMod, 0.5), (K::LumOff, 0.5)], "FFFFFF");
        near("FFFFFF", &[(K::LumOff, 0.5), (K::LumMod, 0.5)], "808080");
    }

    /// Colours as Word and PowerPoint draw them, both alike (measured by
    /// the docx4j project in the PDF files of Office 365).
    #[test]
    fn transforms_match_office() {
        use OpKind as K;
        for (kind, v, want) in [
            (K::Comp, 0.0, "823715"),
            (K::Inv, 0.0, "FEF1E4"),
            (K::Gray, 0.0, "535353"),
            (K::Gamma, 0.0, "51A5BD"),
            (K::InvGamma, 0.0, "021E39"),
            (K::Channel(0), 0.0, "006082"),
            (K::Channel(0), 0.5, "BC6082"),
            (K::Channel(0), 1.0, "FF6082"),
            (K::ChannelOff(0), -0.25, "006082"),
            (K::ChannelOff(0), 0.25, "8B6082"),
            (K::ChannelMod(0), 0.5, "0C6082"),
            (K::ChannelMod(0), 1.5, "1B6082"),
            (K::Tint, 0.25, "E1E4E8"),
            (K::Tint, 0.5, "BCC5CD"),
        ] {
            near("156082", &[(kind, v)], want);
        }
    }

    /// Where applications differ, both colours count.
    #[test]
    fn saturation_is_read_as_office_and_libreoffice_do() {
        use OpKind as K;
        let Fill::Range(a, b) = color("E8E8E8", &[(K::Sat, 1.0)]) else {
            panic!("one colour");
        };
        assert_eq!((a, b), ((255, 209, 209), (255, 240, 209)));
        // A saturation beyond 1.
        assert!(matches!(
            color("4472C4", &[(K::SatMod, 3.0)]),
            Fill::Range(..)
        ));
        // Black and white have none.
        for c in ["000000", "FFFFFF"] {
            near(c, &[(K::Sat, 1.0)], c);
        }
    }

    #[test]
    fn hue_separates_colours() {
        let c = |v: &str| hex_color(v).expect("hex");
        let white = Fill::Solid(c("FFFFFF"));
        // Everything close to white, black and grey counts, whatever its
        // hue.
        for v in ["F2F2F2", "FFF2CC", "FFFF00", "9BFFFF", "DAE3F3"] {
            assert!(coloured_like(Fill::Solid(c(v)), white), "{v}");
        }
        for v in ["262626", "800000", "0000FF", "203864"] {
            let black = Fill::Solid(c("101010"));
            let like = coloured_like(Fill::Solid(c(v)), black);
            assert_eq!(like, v != "203864", "{v}");
        }
        // Red on dark blue, orange on light blue.
        for (t, u) in [("FF0000", "2F5597"), ("ED7D31", "5B9BD5")] {
            assert!(!coloured_like(Fill::Solid(c(t)), Fill::Solid(c(u))));
        }
        assert!(!coloured_like(white, Fill::Unknown));
        assert!(!coloured_like(white, Fill::Clear));
    }
}
