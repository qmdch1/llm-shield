//! Theme colours of a WordprocessingML document: an element that names a
//! theme colour (`w:themeColor`, `w:themeFill`) is drawn in it, whatever
//! the plain value next to it says.

use std::collections::HashMap;

use super::{Model, Rgb, Scheme, Theme};
use crate::document::ooxml::hex_color;
use crate::document::xml::{Handler, Ns, Start};
use crate::document::Ctx;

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

    /// The colour an element gives: the theme colour its attribute
    /// `theme` names, with the tint or shade of `tint` / `shade`, or the
    /// plain value of `plain`.
    fn color(&self, e: &Start<'_>, plain: &str, [theme, tint, shade]: [&str; 3]) -> Option<Rgb> {
        let named = e.attr(theme).and_then(|n| self.0.get(n.trim()));
        let Some(base) = named else {
            return e.attr(plain).and_then(hex_color);
        };
        let part = |k: &str| {
            let v = u8::from_str_radix(e.attr(k)?.trim(), 16).ok()?;
            Some(f64::from(v) / 255.0)
        };
        Some(match (part(tint), part(shade)) {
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
        })
    }

    /// The colour of `w:color`.
    pub(in crate::document) fn text(&self, e: &Start<'_>) -> Option<Rgb> {
        self.color(e, "val", ["themeColor", "themeTint", "themeShade"])
    }

    /// The colour of `w:background`.
    pub(in crate::document) fn page(&self, e: &Start<'_>) -> Option<Rgb> {
        self.color(e, "color", ["themeColor", "themeTint", "themeShade"])
    }

    /// The fill of `w:shd`.
    pub(in crate::document) fn shading(&self, e: &Start<'_>) -> Option<Rgb> {
        self.color(e, "fill", ["themeFill", "themeFillTint", "themeFillShade"])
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
                .expect("colour");
            let want = hex_color(want).expect("hex");
            let near = |a: u8, b: u8| a.abs_diff(b) <= 2;
            assert!(
                near(got.0, want.0) && near(got.1, want.1) && near(got.2, want.2),
                "{tint:?} {shade:?}: {got:02X?}, Word stores {want:02X?}"
            );
        }
    }
}
