//! Registered graphic sets used by the IPTC IIM decoder.

mod graphic94;
mod graphic96;
mod supplementary;

use super::{
    Area,
    accent::{Alphabet, Diacritic},
    multibyte::DoubleByte94,
    take,
};
use encoding_rs::{
    DecoderResult, ISO_8859_2, ISO_8859_3, ISO_8859_4, ISO_8859_5, ISO_8859_6, ISO_8859_7,
    ISO_8859_8, ISO_8859_10, ISO_8859_13, ISO_8859_14, ISO_8859_15, WINDOWS_1254,
};
use supplementary::Supplement;

/// One graphic position after decoding, including compound JIS characters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Glyph {
    Scalar(char),
    Pair(char, char),
}

impl Glyph {
    pub(super) const fn utf8_len(self) -> usize {
        match self {
            Self::Scalar(character) => character.len_utf8(),
            Self::Pair(first, second) => first.len_utf8() + second.len_utf8(),
        }
    }
}

impl From<char> for Glyph {
    fn from(character: char) -> Self {
        Self::Scalar(character)
    }
}

pub(super) enum Graphic {
    Space,
    Primary(Alphabet, char),
    Glyph(Glyph),
    Diacritic(Diacritic),
    Underline,
}

impl Graphic {
    pub(super) fn into_glyph(self) -> Option<Glyph> {
        match self {
            Self::Space => Some(' '.into()),
            Self::Primary(_, character) => Some(character.into()),
            Self::Glyph(glyph) => Some(glyph),
            Self::Diacritic(_) | Self::Underline => None,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Repertoire {
    Ascii,
    Irv,
    Graphic94(&'static [char; 94]),
    JisKatakana,
    Latin1,
    Latin1Euro,
    TeletexPrimary,
    Supplement(Supplement),
    Graphic96(&'static [char; 96]),
    Greek1987,
    Hebrew1988,
    SingleByte(&'static encoding_rs::Encoding),
    EuroSingleByte(&'static encoding_rs::Encoding),
    DoubleByte94(DoubleByte94),
}

impl Repertoire {
    pub(super) fn set94(suffix: &[u8]) -> Option<Self> {
        Some(match suffix {
            b"@" => Self::Irv,
            b"B" => Self::Ascii,
            b"I" => Self::JisKatakana,
            b"u" => Self::TeletexPrimary,
            b"v" => Self::Supplement(Supplement::Teletex),
            _ => Self::Graphic94(graphic94::designated(suffix)?),
        })
    }

    pub(super) fn set96(final_byte: u8) -> Option<Self> {
        Some(Self::SingleByte(match final_byte {
            b'A' => return Some(Self::Latin1),
            b'B' => ISO_8859_2,
            b'C' => ISO_8859_3,
            b'D' => ISO_8859_4,
            b'L' => ISO_8859_5,
            b'G' => ISO_8859_6,
            b'F' => return Some(Self::Greek1987),
            b'H' => return Some(Self::Hebrew1988),
            // Windows-1254 has the same graphic assignments above its C1 range.
            b'M' => WINDOWS_1254,
            b'R' => return Some(Self::Supplement(Supplement::Latin6937)),
            b'V' => ISO_8859_10,
            b'Y' => ISO_8859_13,
            b'^' => ISO_8859_8, // ISO-IR 198
            b'_' => ISO_8859_14,
            b'b' => ISO_8859_15,
            // ISO-IR 204–206 replace the currency sign in Latin alphabets 1, 4 and 7.
            b'c' => return Some(Self::Latin1Euro),
            b'd' => return Some(Self::EuroSingleByte(ISO_8859_4)),
            b'e' => return Some(Self::EuroSingleByte(ISO_8859_13)),
            b'i' => ISO_8859_7,
            _ => return Some(Self::Graphic96(graphic96::designated(final_byte)?)),
        }))
    }

    pub(super) fn is_94(self) -> bool {
        self.single_byte_94() || matches!(self, Self::DoubleByte94(_))
    }

    pub(super) fn single_byte_94(self) -> bool {
        matches!(
            self,
            Self::Ascii
                | Self::Irv
                | Self::Graphic94(_)
                | Self::JisKatakana
                | Self::TeletexPrimary
                | Self::Supplement(Supplement::Teletex)
        )
    }

    pub(super) fn single_byte(self) -> bool {
        !matches!(self, Self::DoubleByte94(_))
    }

    pub(super) fn unchanged_ascii(self, bytes: &[u8]) -> bool {
        match self {
            Self::Ascii => bytes
                .iter()
                .all(|&byte| matches!(byte, 0x09..=0x0d | 0x20..=0x7e)),
            Self::Irv => bytes.iter().all(|&byte| {
                matches!(byte, 0x09..=0x0d | 0x20..=0x7e) && !matches!(byte, b'$' | b'~')
            }),
            _ => false,
        }
    }

    pub(super) fn graphic(self, first: u8, area: Area, bytes: &mut &[u8]) -> Option<Graphic> {
        if self.is_94() && !(0x21..=0x7e).contains(&first) {
            return None;
        }
        let character = match self {
            Self::Ascii => return Some(Graphic::Primary(Alphabet::Ascii, char::from(first))),
            Self::TeletexPrimary => {
                let character = graphic94::TELETEX[usize::from(first - 0x21)];
                return (character != '\0')
                    .then_some(Graphic::Primary(Alphabet::Teletex, character));
            }
            Self::Irv => Some(graphic94::IRV[usize::from(first - 0x21)]),
            Self::Graphic94(table) => {
                let character = table[usize::from(first - 0x21)];
                (character != '\0').then_some(character)
            }
            // ISO-IR 13 assigns only the first 63 positions of the 94-set.
            Self::JisKatakana if first <= 0x5f => char::from_u32(0xff61 + u32::from(first - 0x21)),
            Self::JisKatakana => None,
            Self::Latin1Euro | Self::EuroSingleByte(_) if first == 0x24 => Some('€'),
            Self::Latin1 | Self::Latin1Euro => Some(char::from(first | 0x80)),
            Self::Supplement(supplement) => return supplement.graphic(first),
            Self::Graphic96(table) => {
                let character = table[usize::from(first - 0x20)];
                (character != '\0').then_some(character)
            }
            // ISO-IR 227 adds three positions to ISO-IR 126 (ISO 8859-7:1987).
            Self::Greek1987 => match first {
                0x24 | 0x25 | 0x2a => None,
                _ => scalar(ISO_8859_7, &[first | 0x80]),
            },
            // ISO-IR 138 has an overline and predates the direction marks.
            Self::Hebrew1988 => match first {
                0x2f => Some('‾'),
                0x7d | 0x7e => None,
                _ => scalar(ISO_8859_8, &[first | 0x80]),
            },
            Self::SingleByte(encoding) | Self::EuroSingleByte(encoding) => {
                scalar(encoding, &[first | 0x80])
            }
            Self::DoubleByte94(plane) => {
                return plane
                    .glyph(first, area.position(take(bytes)?)?)
                    .map(Graphic::Glyph);
            }
        }?;
        Some(Graphic::Glyph(character.into()))
    }
}

pub(super) fn scalar(encoding: &'static encoding_rs::Encoding, bytes: &[u8]) -> Option<char> {
    let mut output = [0; 4];
    let (result, read, written) = encoding
        .new_decoder_without_bom_handling()
        .decode_to_utf8_without_replacement(bytes, &mut output, true);
    if result != DecoderResult::InputEmpty || read != bytes.len() {
        return None;
    }
    let mut characters = std::str::from_utf8(&output[..written]).ok()?.chars();
    let character = characters.next()?;
    characters.next().is_none().then_some(character)
}

#[cfg(test)]
mod tests {
    use super::super::Encoding;

    #[test]
    fn regional_latin_sets_preserve_registered_assignments() {
        let mut output = String::new();
        let sami = Encoding::declared(b"\x1b-V\x1b.X");
        assert_eq!(
            sami.decode(
                b"\xc0\x1bN \x1bN0\x1bNB\x1bNC\x1bND\x1bNM\x1bNN\x1bNO\x1bNb\x1bNc\x1bNd\x1bNm\x1bNn\x1bNo",
                &mut output,
                128,
            ),
            Some("Ā´ʿǞǠǢǬƷǮǟǡǣǭʒǯ".as_bytes()),
        );
        assert_eq!(sami.decode(b"\x1bN!", &mut output, 128), None);
        assert_eq!(sami.decode(b"\x1bNP", &mut output, 128), None);

        let welsh = Encoding::declared(b"\x1b-\\");
        assert_eq!(
            welsh.decode(
                b"\xa4\xa8\xaa\xac\xaf\xb8\xba\xbc\xbd\xbe\xd0\xde\xf0\xfe\xff",
                &mut output,
                128,
            ),
            Some("¤ẀẂỲŸẁẃỳẄẅŴŶŵŷÿ".as_bytes()),
        );
    }

    #[test]
    fn iso_10367_supplements_preserve_graphics_and_unassigned_positions() {
        let mut output = String::new();
        let latin = Encoding::declared(b"\x1b/P");
        assert_eq!(
            latin.decode(
                b"\x1bO)\x1bO*\x1bO9\x1bO:\x1bO5\x1bO;\x1bO`",
                &mut output,
                32
            ),
            Some("‘“’”ð♪\u{2126}".as_bytes()),
        );
        assert_eq!(latin.decode(b"\x1bO@", &mut output, 32), None);

        let boxes = Encoding::declared(b"\x1b-Q");
        assert_eq!(
            boxes.decode(b"\xc0\xca\xcb\xd0\xda\xdd", &mut output, 32),
            Some("┃╋▀│┼▓".as_bytes()),
        );
        assert_eq!(boxes.decode(b"\xcf", &mut output, 32), None);
        assert_eq!(boxes.decode(b"\xde", &mut output, 32), None);
    }

    #[test]
    fn euro_designations_replace_only_the_base_currency_sign() {
        let cases: &[(&[u8], &[u8], &str)] = &[
            (b"\x1b-A", b"\xa4\x1b-c\xa4\xa8\xe9", "¤€¨é"),
            (b"\x1b-d", b"\xa1\xa4\xbd", "Ą€Ŋ"),
            (b"\x1b-e", b"\xa1\xa4\xaa", "”€Ŗ"),
            (b"\x1b.d", b"\x1bN$\x1bN=", "€Ŋ"),
            (b"\x1b/e", b"\x1bO$\x1bO!", "€”"),
        ];
        let mut output = String::new();
        for &(controls, data, expected) in cases {
            output.clear();
            assert_eq!(
                Encoding::declared(controls).decode(data, &mut output, 128),
                Some(expected.as_bytes()),
            );
        }
    }

    #[test]
    fn sami_designations_keep_the_two_registered_repertoires_distinct() {
        let cases: &[(&[u8], &[u8], &str)] = &[
            (
                b"\x1b-]",
                b"\xa0\xa1\xa2\xa3\xa4\xa5\xa6\xa8\xaa\xab\xac\xad\xae\xaf\xb1\xb2\xb3\xb4\xb5\xb8\xb9\xba\xbb\xbc\xbd\xbe\xbf\xc0\xff",
                "\u{a0}ČčĐđǤǥǦǧ«Ǩ\u{ad}ǩŊŋŠš´ŦŧŽž»ƷʒǮǯÀÿ",
            ),
            (b"\x1b-]", b"\xaa\xab\xbb\x1b-h\xaa\xab\xbb", "ǧ«»ǧȞȟ"),
            (b"\x1b.h", b"\x1bN+\x1bN;", "Ȟȟ"),
        ];
        let mut output = String::new();
        for &(controls, data, expected) in cases {
            output.clear();
            assert_eq!(
                Encoding::declared(controls).decode(data, &mut output, 128),
                Some(expected.as_bytes()),
            );
        }
    }
}
