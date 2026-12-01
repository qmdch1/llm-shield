//! Compact confusables / homoglyph folding table (docs/05 #31).
//!
//! NFKC already folds fullwidth, mathematical alphanumerics, circled and
//! superscript letters. This table covers the look-alikes NFKC leaves alone:
//! Cyrillic, Greek, Armenian, Cherokee, Latin small capitals / IPA, negative
//! squared and circled emoji letters, regional indicators and Braille.

/// Sorted by code point (binary searched).
static TABLE: &[(char, char)] = &[
    ('ß', 's'),
    ('ı', 'i'),
    ('ƅ', 'b'),
    ('ƈ', 'c'),
    ('ƌ', 'd'),
    ('ƒ', 'f'),
    ('ɑ', 'a'),
    ('ɒ', 'a'),
    ('ɓ', 'b'),
    ('ɔ', 'c'),
    ('ɕ', 'c'),
    ('ɖ', 'd'),
    ('ɗ', 'd'),
    ('ɛ', 'e'),
    ('ɡ', 'g'),
    ('ɢ', 'g'),
    ('ɦ', 'h'),
    ('ɨ', 'i'),
    ('ɩ', 'i'),
    ('ɪ', 'i'),
    ('ɭ', 'l'),
    ('ɱ', 'm'),
    ('ɲ', 'n'),
    ('ɴ', 'n'),
    ('ɵ', 'o'),
    ('ɹ', 'r'),
    ('ʀ', 'r'),
    ('ʂ', 's'),
    ('ʃ', 's'),
    ('ʈ', 't'),
    ('ʋ', 'v'),
    ('ʏ', 'y'),
    ('ʐ', 'z'),
    ('ʙ', 'b'),
    ('ʜ', 'h'),
    ('ʝ', 'j'),
    ('ʟ', 'l'),
    ('ͱ', 'h'),
    ('ͳ', 't'),
    ('ͼ', 'c'),
    ('Ά', 'a'),
    ('Έ', 'e'),
    ('Ή', 'h'),
    ('Ί', 'i'),
    ('Ό', 'o'),
    ('Ύ', 'y'),
    ('Α', 'a'),
    ('Β', 'b'),
    ('Γ', 'r'),
    ('Ε', 'e'),
    ('Ζ', 'z'),
    ('Η', 'h'),
    ('Ι', 'i'),
    ('Κ', 'k'),
    ('Μ', 'm'),
    ('Ν', 'n'),
    ('Ο', 'o'),
    ('Ρ', 'p'),
    ('Τ', 't'),
    ('Υ', 'y'),
    ('Χ', 'x'),
    ('ά', 'a'),
    ('έ', 'e'),
    ('ή', 'n'),
    ('ί', 'i'),
    ('α', 'a'),
    ('β', 'b'),
    ('γ', 'y'),
    ('δ', 'd'),
    ('ε', 'e'),
    ('ζ', 'z'),
    ('η', 'n'),
    ('ι', 'i'),
    ('κ', 'k'),
    ('μ', 'u'),
    ('ν', 'v'),
    ('ο', 'o'),
    ('ρ', 'p'),
    ('ς', 's'),
    ('σ', 'o'),
    ('τ', 't'),
    ('υ', 'u'),
    ('χ', 'x'),
    ('ω', 'w'),
    ('ό', 'o'),
    ('ύ', 'u'),
    ('ώ', 'w'),
    ('ϲ', 'c'),
    ('ϳ', 'j'),
    ('Ϲ', 'c'),
    ('Ѕ', 's'),
    ('І', 'i'),
    ('Ј', 'j'),
    ('А', 'a'),
    ('В', 'b'),
    ('Е', 'e'),
    ('З', '3'),
    ('К', 'k'),
    ('М', 'm'),
    ('Н', 'h'),
    ('О', 'o'),
    ('Р', 'p'),
    ('С', 'c'),
    ('Т', 't'),
    ('У', 'y'),
    ('Х', 'x'),
    ('Ь', 'b'),
    ('а', 'a'),
    ('в', 'b'),
    ('г', 'r'),
    ('е', 'e'),
    ('к', 'k'),
    ('м', 'm'),
    ('н', 'h'),
    ('о', 'o'),
    ('п', 'n'),
    ('р', 'p'),
    ('с', 'c'),
    ('т', 't'),
    ('у', 'y'),
    ('х', 'x'),
    ('ь', 'b'),
    ('ѕ', 's'),
    ('і', 'i'),
    ('ј', 'j'),
    ('ѡ', 'w'),
    ('ѵ', 'v'),
    ('ү', 'y'),
    ('һ', 'h'),
    ('Ӏ', 'l'),
    ('ӏ', 'l'),
    ('ԁ', 'd'),
    ('ԛ', 'q'),
    ('ԝ', 'w'),
    ('Ս', 'u'),
    ('Օ', 'o'),
    ('ա', 'w'),
    ('զ', 'q'),
    ('հ', 'h'),
    ('ո', 'n'),
    ('ս', 'u'),
    ('օ', 'o'),
    ('Ꭺ', 'a'),
    ('Ꭼ', 'e'),
    ('Ꮃ', 'w'),
    ('Ꮇ', 'm'),
    ('Ꮋ', 'h'),
    ('Ꮪ', 's'),
    ('Ꮯ', 'c'),
    ('Ꮲ', 'p'),
    ('Ꮶ', 'k'),
    ('ᴀ', 'a'),
    ('ᴄ', 'c'),
    ('ᴅ', 'd'),
    ('ᴇ', 'e'),
    ('ᴊ', 'j'),
    ('ᴋ', 'k'),
    ('ᴍ', 'm'),
    ('ᴏ', 'o'),
    ('ᴘ', 'p'),
    ('ᴛ', 't'),
    ('ᴜ', 'u'),
    ('ᴠ', 'v'),
    ('ᴡ', 'w'),
    ('ᴢ', 'z'),
    ('ꜱ', 's'),
    ('ꞯ', 'q'),
];

/// Folds a single character to an ASCII look-alike, if known.
pub fn fold_char(c: char) -> Option<char> {
    if c.is_ascii() {
        return None;
    }
    let cp = c as u32;
    // Negative circled (U+1F150..) and negative squared (U+1F170..) letters.
    if (0x1F150..=0x1F169).contains(&cp) {
        return char::from_u32(b'a' as u32 + (cp - 0x1F150));
    }
    if (0x1F170..=0x1F189).contains(&cp) {
        return char::from_u32(b'a' as u32 + (cp - 0x1F170));
    }
    // Squared latin capital letters (U+1F130..) — not all decomposed by NFKC.
    if (0x1F130..=0x1F149).contains(&cp) {
        return char::from_u32(b'a' as u32 + (cp - 0x1F130));
    }
    // Regional indicator symbols.
    if (0x1F1E6..=0x1F1FF).contains(&cp) {
        return char::from_u32(b'a' as u32 + (cp - 0x1F1E6));
    }
    if (0x2800..=0x28FF).contains(&cp) {
        return braille(cp - 0x2800);
    }
    TABLE
        .binary_search_by(|(k, _)| k.cmp(&c))
        .ok()
        .map(|i| TABLE[i].1)
}

/// Grade-1 Braille letters (dot patterns as bit masks, dot1 = bit0).
fn braille(mask: u32) -> Option<char> {
    const LETTERS: [(u32, char); 26] = [
        (0x01, 'a'),
        (0x03, 'b'),
        (0x09, 'c'),
        (0x19, 'd'),
        (0x11, 'e'),
        (0x0B, 'f'),
        (0x1B, 'g'),
        (0x13, 'h'),
        (0x0A, 'i'),
        (0x1A, 'j'),
        (0x05, 'k'),
        (0x07, 'l'),
        (0x0D, 'm'),
        (0x1D, 'n'),
        (0x15, 'o'),
        (0x0F, 'p'),
        (0x1F, 'q'),
        (0x17, 'r'),
        (0x0E, 's'),
        (0x1E, 't'),
        (0x25, 'u'),
        (0x27, 'v'),
        (0x3A, 'w'),
        (0x2D, 'x'),
        (0x3D, 'y'),
        (0x35, 'z'),
    ];
    if mask == 0 {
        return Some(' ');
    }
    LETTERS.iter().find(|(m, _)| *m == mask).map(|(_, c)| *c)
}

/// True for scripts whose letters appear in [`TABLE`] as Latin look-alikes.
pub fn is_confusable_script(c: char) -> bool {
    matches!(c as u32, 0x0370..=0x03FF | 0x0400..=0x052F | 0x0530..=0x058F | 0x13A0..=0x13FF)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_sorted() {
        for w in TABLE.windows(2) {
            assert!(w[0].0 < w[1].0, "{:?} >= {:?}", w[0].0, w[1].0);
        }
    }

    #[test]
    fn folds() {
        assert_eq!(fold_char('о'), Some('o'));
        assert_eq!(fold_char('Ι'), Some('i'));
        assert_eq!(fold_char('🅰'), Some('a'));
        assert_eq!(fold_char('🇮'), Some('i'));
        assert_eq!(fold_char('⠁'), Some('a'));
        assert_eq!(fold_char('x'), None);
    }
}
