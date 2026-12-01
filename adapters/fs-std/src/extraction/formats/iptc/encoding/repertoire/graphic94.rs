//! ISO 2375 single-byte 94-character graphics in position order.

mod inis;
mod ocr;

pub(super) fn designated(suffix: &[u8]) -> Option<&'static [char; 94]> {
    Some(match suffix {
        b"A" => &BRITISH,
        b"C" => &NATS_SEFI,
        b"D" => &NATS_SEFI_SECONDARY,
        b"E" => &NATS_DANO,
        b"F" => &NATS_DANO_SECONDARY,
        b"G" => &SWEDISH,
        b"H" => &SWEDISH_NAMES,
        b"J" => &JAPANESE_ROMAN,
        b"K" => &GERMAN,
        b"L" => &PORTUGUESE_OLIVETTI,
        b"N" => &CYRILLIC,
        b"R" => &FRENCH_FIRST,
        b"T" => &CHINESE_ROMAN,
        b"V" => &VIEWDATA,
        b"W" => &inis::LATIN,
        b"Y" => &ITALIAN,
        b"Z" => &SPANISH_OLIVETTI,
        b"[" => &GREEK,
        b"\\" => &LATIN_GREEK_CAPITALS,
        b"]" => &inis::SCIENTIFIC,
        b"^" => &inis::CYRILLIC,
        b"`" => &NORWEGIAN,
        b"a" => &NORWEGIAN_ALTERNATE,
        b"f" => &FRENCH,
        b"g" => &PORTUGUESE_IBM,
        b"h" => &SPANISH_IBM,
        b"i" => &HUNGARIAN,
        b"j" => &GREEK_ELOT,
        b"k" => &ARABIC_ASMO_449,
        b"w" => &CANADIAN_FIRST,
        b"x" => &CANADIAN_SECOND,
        b"z" => &YUGOSLAV_LATIN,
        b"{" => &SERBIAN,
        b"}" => &MACEDONIAN,
        b"!@" => &GREEK_TELEMATIC,
        b"!A" => &CUBAN_SPANISH,
        _ => return ocr::designated(suffix),
    })
}

const fn ascii() -> [char; 94] {
    let mut table = ['\0'; 94];
    let mut index = 0;
    while index < table.len() {
        table[index] = (index as u8 + 0x21) as char;
        index += 1;
    }
    table
}

const fn replace(mut table: [char; 94], changes: &[(u8, char)]) -> [char; 94] {
    let mut index = 0;
    while index < changes.len() {
        let (byte, character) = changes[index];
        table[(byte - 0x21) as usize] = character;
        index += 1;
    }
    table
}

const fn range(mut table: [char; 94], start: u8, values: &[char]) -> [char; 94] {
    let mut index = 0;
    while index < values.len() {
        table[(start - 0x21) as usize + index] = values[index];
        index += 1;
    }
    table
}

// The national editions share ISO 646 positions outside their registered replacements.
pub(super) const IRV: [char; 94] = replace(ascii(), &[(b'$', '¤'), (b'~', '‾')]);
// ISO-IR 102, basic Teletex graphics.
pub(super) const TELETEX: [char; 94] = replace(
    ascii(),
    &[
        (b'$', '¤'),
        (b'\\', '\0'),
        (b'^', '\0'),
        (b'`', '\0'),
        (b'{', '\0'),
        (b'}', '\0'),
        (b'~', '\0'),
    ],
);
const BRITISH: [char; 94] = replace(ascii(), &[(b'#', '£'), (b'~', '‾')]);
// ISO-IR 47, BSI viewdata and broadcast teletext alphanumerics.
const VIEWDATA: [char; 94] = replace(
    ascii(),
    &[
        (b'#', '£'),
        (b'[', '←'),
        (b'\\', '½'),
        (b']', '→'),
        (b'^', '↑'),
        (b'_', '⌗'),
        (b'`', '―'),
        (b'{', '¼'),
        (b'|', '‖'),
        (b'}', '¾'),
        (b'~', '÷'),
    ],
);
// ISO-IR 14, JIS X 0201 Roman.
const JAPANESE_ROMAN: [char; 94] = replace(ascii(), &[(b'\\', '¥'), (b'~', '‾')]);
const SWEDISH: [char; 94] = replace(
    IRV,
    &[
        (b'[', 'Ä'),
        (b'\\', 'Ö'),
        (b']', 'Å'),
        (b'{', 'ä'),
        (b'|', 'ö'),
        (b'}', 'å'),
    ],
);
// ISO-IR 11, Swedish graphics for official names.
const SWEDISH_NAMES: [char; 94] = replace(
    SWEDISH,
    &[(b'@', 'É'), (b'^', 'Ü'), (b'`', 'é'), (b'~', 'ü')],
);
const ITALIAN: [char; 94] = replace(
    ascii(),
    &[
        (b'#', '£'),
        (b'@', '§'),
        (b'[', '°'),
        (b'\\', 'ç'),
        (b']', 'é'),
        (b'`', 'ù'),
        (b'{', 'à'),
        (b'|', 'ò'),
        (b'}', 'è'),
        (b'~', 'ì'),
    ],
);
const PORTUGUESE_OLIVETTI: [char; 94] = replace(
    ascii(),
    &[
        (b'@', '§'),
        (b'[', 'Ã'),
        (b'\\', 'Ç'),
        (b']', 'Õ'),
        (b'{', 'ã'),
        (b'|', 'ç'),
        (b'}', 'õ'),
        (b'~', '°'),
    ],
);
const SPANISH_OLIVETTI: [char; 94] = replace(
    ascii(),
    &[
        (b'#', '£'),
        (b'@', '§'),
        (b'[', '¡'),
        (b'\\', 'Ñ'),
        (b']', '¿'),
        (b'{', '°'),
        (b'|', 'ñ'),
        (b'}', 'ç'),
    ],
);
const GERMAN: [char; 94] = replace(
    ascii(),
    &[
        (b'@', '§'),
        (b'[', 'Ä'),
        (b'\\', 'Ö'),
        (b']', 'Ü'),
        (b'{', 'ä'),
        (b'|', 'ö'),
        (b'}', 'ü'),
        (b'~', 'ß'),
    ],
);
const NORWEGIAN: [char; 94] = replace(
    ascii(),
    &[
        (b'[', 'Æ'),
        (b'\\', 'Ø'),
        (b']', 'Å'),
        (b'{', 'æ'),
        (b'|', 'ø'),
        (b'}', 'å'),
        (b'~', '‾'),
    ],
);
// ISO-IR 61 assigns SECTION SIGN at 2/3 and VERTICAL LINE at 7/14.
const NORWEGIAN_ALTERNATE: [char; 94] = replace(NORWEGIAN, &[(b'#', '§'), (b'~', '|')]);
const FRENCH: [char; 94] = replace(
    ascii(),
    &[
        (b'#', '£'),
        (b'@', 'à'),
        (b'[', '°'),
        (b'\\', 'ç'),
        (b']', '§'),
        (b'`', 'µ'),
        (b'{', 'é'),
        (b'|', 'ù'),
        (b'}', 'è'),
        (b'~', '¨'),
    ],
);
// ISO-IR 25, the first French edition of NF Z 62-010.
const FRENCH_FIRST: [char; 94] = replace(FRENCH, &[(b'`', '`')]);
// ISO-IR 57, GB 1988-80.
const CHINESE_ROMAN: [char; 94] = replace(ascii(), &[(b'$', '¥'), (b'~', '‾')]);
const PORTUGUESE_IBM: [char; 94] = replace(PORTUGUESE_OLIVETTI, &[(b'@', '´'), (b'~', '‾')]);
const SPANISH_IBM: [char; 94] = replace(
    ascii(),
    &[
        (b'@', '∙'),
        (b'[', '¡'),
        (b'\\', 'Ñ'),
        (b']', 'Ç'),
        (b'^', '¿'),
        (b'{', '´'),
        (b'|', 'ñ'),
        (b'}', 'ç'),
        (b'~', '¨'),
    ],
);
const HUNGARIAN: [char; 94] = replace(
    ascii(),
    &[
        (b'$', '¤'),
        (b'@', 'Á'),
        (b'[', 'É'),
        (b'\\', 'Ö'),
        (b']', 'Ü'),
        (b'`', 'á'),
        (b'{', 'é'),
        (b'|', 'ö'),
        (b'}', 'ü'),
        (b'~', '˝'),
    ],
);
const CANADIAN_FIRST: [char; 94] = replace(
    ascii(),
    &[
        (b'@', 'à'),
        (b'[', 'â'),
        (b'\\', 'ç'),
        (b']', 'ê'),
        (b'^', 'î'),
        (b'`', 'ô'),
        (b'{', 'é'),
        (b'|', 'ù'),
        (b'}', 'è'),
        (b'~', 'û'),
    ],
);
const CANADIAN_SECOND: [char; 94] = replace(CANADIAN_FIRST, &[(b'^', 'É')]);

// ISO-IR 8-1/2 and 9-1/2. Use the RFC 1345 private-use values for unit spaces A and B.
const NATS_SEFI: [char; 94] = replace(
    ascii(),
    &[
        (b'@', '\u{e002}'),
        (b'[', 'Ä'),
        (b'\\', 'Ö'),
        (b']', 'Å'),
        (b'^', '■'),
        (b'`', '\u{e003}'),
        (b'{', 'ä'),
        (b'|', 'ö'),
        (b'}', 'å'),
        (b'~', '–'),
    ],
);
const NATS_DANO: [char; 94] = replace(
    NATS_SEFI,
    &[
        (b'"', '«'),
        (b'#', '»'),
        (b'[', 'Æ'),
        (b'\\', 'Ø'),
        (b'{', 'æ'),
        (b'|', 'ø'),
    ],
);
const NATS_SEFI_SECONDARY: [char; 94] = replace(
    ['\0'; 94],
    &[
        (b'A', 'À'),
        (b'D', 'Đ'),
        (b'E', 'É'),
        (b'P', 'Þ'),
        (b'U', 'Ü'),
        (b'[', 'Æ'),
        (b'\\', 'Ø'),
        (b'a', 'à'),
        (b'd', 'đ'),
        (b'e', 'é'),
        (b'p', 'þ'),
        (b'u', 'ü'),
        (b'{', 'æ'),
        (b'|', 'ø'),
    ],
);
const NATS_DANO_SECONDARY: [char; 94] = replace(
    NATS_SEFI_SECONDARY,
    &[(b'[', 'Ä'), (b'\\', 'Ö'), (b'{', 'ä'), (b'|', 'ö')],
);

// ISO-IR 18. Spacing Greek marks use their current Unicode assignments.
const GREEK: [char; 94] = range(
    replace(ascii(), &[(b'#', '£')]),
    0x40,
    &[
        '´', 'α', 'β', 'ψ', 'δ', 'ε', 'φ', 'γ', 'η', 'ι', 'ξ', 'κ', 'λ', 'μ', 'ν', 'ο', 'π', 'ͺ',
        'ρ', 'σ', 'τ', 'θ', 'ω', 'ς', 'χ', 'υ', 'ζ', '῏', '᾿', '῎', '~', '_', '`', 'Α', 'Β', 'Ψ',
        'Δ', 'Ε', 'Φ', 'Γ', 'Η', 'Ι', 'Ξ', 'Κ', 'Λ', 'Μ', 'Ν', 'Ο', 'Π', '\0', 'Ρ', 'Σ', 'Τ', 'Θ',
        'Ω', '·', 'Χ', 'Υ', 'Ζ', '῟', '῾', '῞', '¨',
    ],
);

// ISO-IR 19 keeps Latin capitals in columns 4–5 and places Greek capitals in 6–7.
const LATIN_GREEK_CAPITALS: [char; 94] = range(
    replace(ascii(), &[(b'#', '£'), (b'~', '¨')]),
    b'a',
    &[
        'Α', 'Β', 'Ψ', 'Δ', 'Ε', 'Φ', 'Γ', 'Η', 'Ι', 'Ξ', 'Κ', 'Λ', 'Μ', 'Ν', 'Ο', 'Π', '\0', 'Ρ',
        'Σ', 'Τ', 'Θ', 'Ω', '·', 'Χ', 'Υ', 'Ζ',
    ],
);

// ISO-IR 88 leaves J/j and uppercase W unassigned; lowercase w is final sigma.
const GREEK_ELOT: [char; 94] = range(
    range(
        IRV,
        b'A',
        &[
            'Α', 'Β', 'Γ', 'Δ', 'Ε', 'Ζ', 'Η', 'Θ', 'Ι', '\0', 'Κ', 'Λ', 'Μ', 'Ν', 'Ξ', 'Ο', 'Π',
            'Ρ', 'Σ', 'Τ', 'Υ', 'Φ', '\0', 'Χ', 'Ψ', 'Ω',
        ],
    ),
    b'a',
    &[
        'α', 'β', 'γ', 'δ', 'ε', 'ζ', 'η', 'θ', 'ι', '\0', 'κ', 'λ', 'μ', 'ν', 'ξ', 'ο', 'π', 'ρ',
        'σ', 'τ', 'υ', 'φ', 'ς', 'χ', 'ψ', 'ω',
    ],
);

// ISO-IR 89 (ASMO 449). Use logical Unicode punctuation for RTL mirroring.
const ARABIC_ASMO_449: [char; 94] = range(
    range(
        replace(IRV, &[(b',', '،'), (b';', '؛'), (b'?', '؟')]),
        b'A',
        &[
            'ء', 'آ', 'أ', 'ؤ', 'إ', 'ئ', 'ا', 'ب', 'ة', 'ت', 'ث', 'ج', 'ح', 'خ', 'د', 'ذ', 'ر',
            'ز', 'س', 'ش', 'ص', 'ض', 'ط', 'ظ', 'ع', 'غ',
        ],
    ),
    b'`',
    &[
        'ـ', 'ف', 'ق', 'ك', 'ل', 'م', 'ن', 'ه', 'و', 'ى', 'ي', '\u{064b}', '\u{064c}', '\u{064d}',
        '\u{064e}', '\u{064f}', '\u{0650}', '\u{0651}', '\u{0652}', '\0', '\0', '\0', '\0', '\0',
        '\0', '\0', '\0',
    ],
);

// ISO-IR 37 is the two-case ISO 5427 graphic set in the register. The
// similarly named single-case KOI-7 conversion loses the lowercase columns.
const CYRILLIC: [char; 94] = range(
    IRV,
    0x40,
    &[
        'ю', 'а', 'б', 'ц', 'д', 'е', 'ф', 'г', 'х', 'и', 'й', 'к', 'л', 'м', 'н', 'о', 'п', 'я',
        'р', 'с', 'т', 'у', 'ж', 'в', 'ь', 'ы', 'з', 'ш', 'э', 'щ', 'ч', 'ъ', 'Ю', 'А', 'Б', 'Ц',
        'Д', 'Е', 'Ф', 'Г', 'Х', 'И', 'Й', 'К', 'Л', 'М', 'Н', 'О', 'П', 'Я', 'Р', 'С', 'Т', 'У',
        'Ж', 'В', 'Ь', 'Ы', 'З', 'Ш', 'Э', 'Щ', 'Ч',
    ],
);

// ISO-IR 141, the Yugoslav Latin set.
const YUGOSLAV_LATIN: [char; 94] = replace(
    ascii(),
    &[
        (b'@', 'Ž'),
        (b'[', 'Š'),
        (b'\\', 'Đ'),
        (b']', 'Ć'),
        (b'^', 'Č'),
        (b'`', 'ž'),
        (b'{', 'š'),
        (b'|', 'đ'),
        (b'}', 'ć'),
        (b'~', 'č'),
    ],
);

// ISO-IR 146 and 147 assign the same positions except for two letters.
const SERBIAN: [char; 94] = range(
    ascii(),
    b'@',
    &[
        'Ж', 'А', 'Б', 'Ц', 'Д', 'Е', 'Ф', 'Г', 'Х', 'И', 'Ј', 'К', 'Л', 'М', 'Н', 'О', 'П', 'Љ',
        'Р', 'С', 'Т', 'У', 'В', 'Њ', 'Џ', 'Ѕ', 'З', 'Ш', 'Ђ', 'Ћ', 'Ч', '_', 'ж', 'а', 'б', 'ц',
        'д', 'е', 'ф', 'г', 'х', 'и', 'ј', 'к', 'л', 'м', 'н', 'о', 'п', 'љ', 'р', 'с', 'т', 'у',
        'в', 'њ', 'џ', 'ѕ', 'з', 'ш', 'ђ', 'ћ', 'ч',
    ],
);
const MACEDONIAN: [char; 94] = replace(
    SERBIAN,
    &[(b'\\', 'Ѓ'), (b']', 'Ќ'), (b'|', 'ѓ'), (b'}', 'ќ')],
);

// ISO-IR 150. Note 2 defines 5/2 as sigma on reception; 5/3 is its normal position.
const GREEK_TELEMATIC: [char; 94] = range(
    IRV,
    b'A',
    &[
        'Α', 'Β', 'Γ', 'Δ', 'Ε', 'Ζ', 'Η', 'Θ', 'Ι', 'Κ', 'Λ', 'Μ', 'Ν', 'Ξ', 'Ο', 'Π', 'Ρ', 'Σ',
        'Σ', 'Τ', 'Υ', 'Φ', 'Χ', 'Ψ', 'Ω', '\0', '[', '\\', ']', '^', '_', '\0', 'α', 'β', 'γ',
        'δ', 'ε', 'ζ', 'η', 'θ', 'ι', 'κ', 'λ', 'μ', 'ν', 'ξ', 'ο', 'π', 'ρ', 'ς', 'σ', 'τ', 'υ',
        'φ', 'χ', 'ψ', 'ω', '\0', '{', '|', '}', '¯',
    ],
);

// ISO-IR 151, the Cuban Spanish telematic set.
const CUBAN_SPANISH: [char; 94] = replace(
    ascii(),
    &[
        (b'$', '¤'),
        (b'[', '¡'),
        (b'\\', 'Ñ'),
        (b'^', '¿'),
        (b'{', '´'),
        (b'|', 'ñ'),
        (b'}', '['),
        (b'~', '¨'),
    ],
);
