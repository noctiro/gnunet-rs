//! ISO-IR 103 Teletex and ISO-IR 156 combining graphic sets.

use super::{Alphabet, Diacritic, Graphic};

#[derive(Clone, Copy)]
pub(in super::super) enum Supplement {
    Latin6937,
    Teletex,
}

impl Supplement {
    pub(super) fn graphic(self, first: u8) -> Option<Graphic> {
        let column = first & 0x0f;
        let index = usize::from(column);
        let character = match (self, first >> 4) {
            (Self::Latin6937, 2) => LATIN_PUNCTUATION[index],
            (Self::Teletex, 2) => TELETEX_PUNCTUATION[index],
            (Self::Latin6937, 3) => LATIN_SYMBOLS[index],
            (Self::Teletex, 3) => TELETEX_SYMBOLS[index],
            (Self::Latin6937, 4) => {
                return Diacritic::new(column, Alphabet::Ascii).map(Graphic::Diacritic);
            }
            (Self::Teletex, 4) if column == 12 => return Some(Graphic::Underline),
            (Self::Teletex, 4) => {
                return Diacritic::new(column, Alphabet::Teletex).map(Graphic::Diacritic);
            }
            (Self::Latin6937, 5) => LATIN_ADDITIONAL[index],
            (_, 6) => LETTERS_6[index],
            (_, 7) => LETTERS_7[index],
            _ => return None,
        };
        (character != '\0').then_some(Graphic::Glyph(character.into()))
    }
}

const TELETEX_PUNCTUATION: [char; 16] = [
    '\0', '¡', '¢', '£', '$', '¥', '#', '§', '¤', '\0', '\0', '«', '\0', '\0', '\0', '\0',
];
const LATIN_PUNCTUATION: [char; 16] = [
    '\u{a0}', '¡', '¢', '£', '\0', '¥', '\0', '§', '¤', '‘', '“', '«', '←', '↑', '→', '↓',
];
const TELETEX_SYMBOLS: [char; 16] = [
    '°', '±', '²', '³', '×', 'µ', '¶', '·', '÷', '\0', '\0', '»', '¼', '½', '¾', '¿',
];
const LATIN_SYMBOLS: [char; 16] = [
    '°', '±', '²', '³', '×', 'µ', '¶', '·', '÷', '’', '”', '»', '¼', '½', '¾', '¿',
];
const LATIN_ADDITIONAL: [char; 16] = [
    '―', '¹', '®', '©', '™', '♪', '¬', '¦', '\0', '\0', '\0', '\0', '⅛', '⅜', '⅝', '⅞',
];
const LETTERS_6: [char; 16] = [
    'Ω', 'Æ', 'Đ', 'ª', 'Ħ', '\0', 'Ĳ', 'Ŀ', 'Ł', 'Ø', 'Œ', 'º', 'Þ', 'Ŧ', 'Ŋ', 'ŉ',
];
const LETTERS_7: [char; 16] = [
    'ĸ', 'æ', 'đ', 'ð', 'ħ', 'ı', 'ĳ', 'ŀ', 'ł', 'ø', 'œ', 'ß', 'þ', 'ŧ', 'ŋ', '\u{ad}',
];
