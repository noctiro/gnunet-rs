//! Composition of ISO 6937 and Teletex non-spacing graphics.

use super::repertoire::{Glyph, Graphic};

#[derive(Clone, Copy)]
struct Accent {
    bases: &'static [u8],
    letters: &'static [char],
}

impl Accent {
    const fn new<const N: usize>(bases: &'static [u8; N], letters: &'static [char; N]) -> Self {
        Self { bases, letters }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Alphabet {
    Ascii,
    Teletex,
}

#[derive(Clone, Copy)]
pub(super) struct Diacritic {
    column: u8,
    alphabet: Alphabet,
}

impl Diacritic {
    pub(super) fn new(column: u8, alphabet: Alphabet) -> Option<Self> {
        ACCENTS.get(usize::from(column))?.as_ref()?;
        Some(Self { column, alphabet })
    }

    pub(super) fn permits_invocation(self) -> bool {
        matches!(self.alphabet, Alphabet::Ascii)
    }

    fn compose(self, base: Graphic) -> Option<Glyph> {
        let byte = match (self.alphabet, base) {
            (_, Graphic::Space) => b' ',
            (Alphabet::Ascii, Graphic::Primary(Alphabet::Ascii, byte))
            | (Alphabet::Teletex, Graphic::Primary(Alphabet::Teletex, byte)) => {
                u8::try_from(byte).ok()?
            }
            _ => return None,
        };
        // T.61 (1988), Annex B, uses all spacing accents and names LG11
        // small g with acute. ISO 6937 names that same code g with cedilla.
        let character = match (self.alphabet, self.column, byte) {
            (Alphabet::Teletex, 0x1, b' ') => '`',
            (Alphabet::Teletex, 0x3, b' ') => '^',
            (Alphabet::Teletex, 0x4, b' ') => '~',
            (Alphabet::Teletex, 0x2, b'g') => 'ǵ',
            _ => {
                let accent = ACCENTS[usize::from(self.column)]?;
                let index = accent.bases.iter().position(|&base| base == byte)?;
                accent.letters[index]
            }
        };
        Some(character.into())
    }
}

#[derive(Default)]
pub(super) enum Composition {
    #[default]
    Ready,
    Underline,
    Accent(Diacritic),
}

impl Composition {
    pub(super) fn ready(&self) -> bool {
        matches!(self, Self::Ready)
    }

    pub(super) fn permits_presentation(&self) -> bool {
        !matches!(self, Self::Accent(_))
    }

    pub(super) fn permits_invocation(&self) -> bool {
        match self {
            Self::Accent(mark) => mark.permits_invocation(),
            Self::Ready | Self::Underline => true,
        }
    }

    pub(super) fn read(&mut self, graphic: Graphic) -> Option<Option<Glyph>> {
        match (std::mem::take(self), graphic) {
            (Self::Ready, Graphic::Underline) => {
                *self = Self::Underline;
                Some(None)
            }
            (Self::Ready | Self::Underline, Graphic::Diacritic(mark)) => {
                *self = Self::Accent(mark);
                Some(None)
            }
            (Self::Accent(mark), base) => Some(Some(mark.compose(base)?)),
            (Self::Ready | Self::Underline, graphic) => Some(Some(graphic.into_glyph()?)),
        }
    }
}

// ISO/IEC 6937 table 4 and Annex C. Space selects the spacing mark where
// assigned. Acute plus small g names g with cedilla (clause 8.3, note 11).
const ACCENTS: [Option<Accent>; 16] = [
    None,
    Some(Accent::new(
        b"AEIOUaeiou",
        &['À', 'È', 'Ì', 'Ò', 'Ù', 'à', 'è', 'ì', 'ò', 'ù'],
    )),
    Some(Accent::new(
        b" ACEILNORSUYZacegilnorsuyz",
        &[
            '´', 'Á', 'Ć', 'É', 'Í', 'Ĺ', 'Ń', 'Ó', 'Ŕ', 'Ś', 'Ú', 'Ý', 'Ź', 'á', 'ć', 'é', 'ģ',
            'í', 'ĺ', 'ń', 'ó', 'ŕ', 'ś', 'ú', 'ý', 'ź',
        ],
    )),
    Some(Accent::new(
        b"ACEGHIJOSUWYaceghijosuwy",
        &[
            'Â', 'Ĉ', 'Ê', 'Ĝ', 'Ĥ', 'Î', 'Ĵ', 'Ô', 'Ŝ', 'Û', 'Ŵ', 'Ŷ', 'â', 'ĉ', 'ê', 'ĝ', 'ĥ',
            'î', 'ĵ', 'ô', 'ŝ', 'û', 'ŵ', 'ŷ',
        ],
    )),
    Some(Accent::new(
        b"AINOUainou",
        &['Ã', 'Ĩ', 'Ñ', 'Õ', 'Ũ', 'ã', 'ĩ', 'ñ', 'õ', 'ũ'],
    )),
    Some(Accent::new(
        b" AEIOUaeiou",
        &['¯', 'Ā', 'Ē', 'Ī', 'Ō', 'Ū', 'ā', 'ē', 'ī', 'ō', 'ū'],
    )),
    Some(Accent::new(
        b" AGUagu",
        &['˘', 'Ă', 'Ğ', 'Ŭ', 'ă', 'ğ', 'ŭ'],
    )),
    Some(Accent::new(
        b" CEGIZcegz",
        &['˙', 'Ċ', 'Ė', 'Ġ', 'İ', 'Ż', 'ċ', 'ė', 'ġ', 'ż'],
    )),
    Some(Accent::new(
        b" AEIOUYaeiouy",
        &[
            '¨', 'Ä', 'Ë', 'Ï', 'Ö', 'Ü', 'Ÿ', 'ä', 'ë', 'ï', 'ö', 'ü', 'ÿ',
        ],
    )),
    None,
    Some(Accent::new(b" AUau", &['˚', 'Å', 'Ů', 'å', 'ů'])),
    Some(Accent::new(
        b" CGKLNRSTcklnrst",
        &[
            '¸', 'Ç', 'Ģ', 'Ķ', 'Ļ', 'Ņ', 'Ŗ', 'Ş', 'Ţ', 'ç', 'ķ', 'ļ', 'ņ', 'ŗ', 'ş', 'ţ',
        ],
    )),
    None,
    Some(Accent::new(b" OUou", &['˝', 'Ő', 'Ű', 'ő', 'ű'])),
    Some(Accent::new(
        b" AEIUaeiu",
        &['˛', 'Ą', 'Ę', 'Į', 'Ų', 'ą', 'ę', 'į', 'ų'],
    )),
    Some(Accent::new(
        b" CDELNRSTZcdelnrstz",
        &[
            'ˇ', 'Č', 'Ď', 'Ě', 'Ľ', 'Ň', 'Ř', 'Š', 'Ť', 'Ž', 'č', 'ď', 'ě', 'ľ', 'ň', 'ř', 'š',
            'ť', 'ž',
        ],
    )),
];
