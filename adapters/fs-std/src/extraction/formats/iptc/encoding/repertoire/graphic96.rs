//! ISO 2375 single-byte 96-character graphics in position order.

pub(super) fn designated(final_byte: u8) -> Option<&'static [char; 96]> {
    Some(match final_byte {
        b'@' => &ECMA_CYRILLIC,
        b'E' => &CANADIAN_SUPPLEMENT,
        b'I' => &CZECH,
        b'N' => &LATIN_RESIDUAL,
        b'O' => &GOST_CYRILLIC,
        b'P' => &LATIN_SUPPLEMENT,
        b'Q' => &BOX_DRAWING,
        b'T' => &THAI,
        b'X' => &SAMI_SUPPLEMENT,
        b'\\' => &WELSH,
        b']' => &SAMI,
        b'f' => &ROMANIAN,
        b'h' => &SAMI_ROMANI,
        _ => return None,
    })
}

// ISO-IR 111 (ECMA-113:1986).
const ECMA_CYRILLIC: [char; 96] = [
    '\u{a0}', 'Ё', 'Ђ', 'Ѓ', 'Є', 'Ѕ', 'І', 'Ї', 'Ј', 'Љ', 'Њ', 'Ћ', 'Ќ', '\u{ad}', 'Ў', 'Џ', '№',
    'ё', 'ђ', 'ѓ', 'є', 'ѕ', 'і', 'ї', 'ј', 'љ', 'њ', 'ћ', 'ќ', '¤', 'ў', 'џ', 'А', 'Б', 'В', 'Г',
    'Д', 'Е', 'Ж', 'З', 'И', 'Й', 'К', 'Л', 'М', 'Н', 'О', 'П', 'Р', 'С', 'Т', 'У', 'Ф', 'Х', 'Ц',
    'Ч', 'Ш', 'Щ', 'Ъ', 'Ы', 'Ь', 'Э', 'Ю', 'Я', 'а', 'б', 'в', 'г', 'д', 'е', 'ж', 'з', 'и', 'й',
    'к', 'л', 'м', 'н', 'о', 'п', 'р', 'с', 'т', 'у', 'ф', 'х', 'ц', 'ч', 'ш', 'щ', 'ъ', 'ы', 'ь',
    'э', 'ю', 'я',
];

// ISO-IR 123 (CSA Z243.4-1985 supplementary graphics).
const CANADIAN_SUPPLEMENT: [char; 96] = [
    '\u{a0}', '¡', '¨', '£', '¢', '¥', '±', '´', '⁽', '⁾', '½', '⁺', '¸', '\u{ad}', '·', '⁻', '⁰',
    '¹', '²', '³', '⁴', '⁵', '⁶', '⁷', '⁸', '⁹', '¼', '¾', '≤', '≠', '≥', '¿', 'À', 'Á', 'Â', 'Ç',
    'È', 'É', 'Ê', 'Ë', 'Í', 'Î', 'Ï', 'Ñ', 'Ó', 'Ô', 'Ù', 'Ú', 'Û', 'Ü', '®', '§', '¶', 'µ', 'ª',
    'º', '‘', '’', '“', '”', '«', '»', '°', '¦', 'à', 'á', 'â', 'ç', 'è', 'é', 'ê', 'ë', 'í', 'î',
    'ï', 'ñ', 'ó', 'ô', 'ù', 'ú', 'û', 'ü', '©', '─', '│', '└', '┘', '┐', '┌', '├', '┴', '┤', '┬',
    '┼', '¬', '█',
];

// ISO-IR 153 (ST SEV 358-88), distinct from ECMA-113 and ISO 8859-5.
const GOST_CYRILLIC: [char; 96] = {
    let mut table = ['\0'; 96];
    table[0] = '\u{a0}';
    table[1] = 'Ё';
    table[0x0d] = '\u{ad}';
    table[0x51] = 'ё';
    let mut index = 0;
    while index < 64 {
        table[0x10 + index] = ECMA_CYRILLIC[0x20 + index];
        index += 1;
    }
    table
};

// ISO-IR 139 (CSN 369103), from the ECMA registration as listed in RFC 1345.
const CZECH: [char; 96] = [
    '\u{a0}', 'Ą', '˘', 'Ł', '$', 'Ľ', 'Ś', '§', '¨', 'Š', 'Ş', 'Ť', 'Ź', '\u{ad}', 'Ž', 'Ż', '°',
    'ą', '˛', 'ł', '´', 'ľ', 'ś', 'ˇ', '¸', 'š', 'ş', 'ť', 'ź', '˝', 'ž', 'ż', 'Ŕ', 'Á', 'Â', 'Ă',
    'Ä', 'Ĺ', 'Ć', 'Ç', 'Č', 'É', 'Ę', 'Ë', 'Ě', 'Í', 'Î', 'Ď', 'Đ', 'Ń', 'Ň', 'Ó', 'Ô', 'Ő', 'Ö',
    '×', 'Ř', 'Ů', 'Ú', 'Ű', 'Ü', 'Ý', 'Ţ', 'ß', 'ŕ', 'á', 'â', 'ă', 'ä', 'ĺ', 'ć', 'ç', 'č', 'é',
    'ę', 'ë', 'ě', 'í', 'î', 'ď', 'đ', 'ń', 'ň', 'ó', 'ô', 'ő', 'ö', '÷', 'ř', 'ů', 'ú', 'ű', 'ü',
    'ý', 'ţ', '˙',
];

// ISO-IR 152, the 25 ISO 6937 graphics absent from ISO 8859 parts 1–9.
// The graphic chart and ISO 6937 place the right double quote at 3/10.
const LATIN_RESIDUAL: [char; 96] = {
    let mut table = ['\0'; 96];
    let assignments = [
        (0xaa, '“'),
        (0xac, '←'),
        (0xad, '↑'),
        (0xae, '→'),
        (0xaf, '↓'),
        (0xba, '”'),
        (0xd4, '™'),
        (0xd5, '♪'),
        (0xdc, '⅛'),
        (0xdd, '⅜'),
        (0xde, '⅝'),
        (0xdf, '⅞'),
        (0xe0, '\u{2126}'),
        (0xe6, 'Ĳ'),
        (0xe7, 'Ŀ'),
        (0xea, 'Œ'),
        (0xec, 'Ŵ'),
        (0xed, 'Ŷ'),
        (0xee, 'Ÿ'),
        (0xef, 'ŉ'),
        (0xf6, 'ĳ'),
        (0xf7, 'ŀ'),
        (0xfa, 'œ'),
        (0xfc, 'ŵ'),
        (0xfd, 'ŷ'),
    ];
    let mut index = 0;
    while index < assignments.len() {
        let (byte, value) = assignments[index];
        table[byte - 0xa0] = value;
        index += 1;
    }
    table
};

// ISO-IR 154, the additional Latin set of ISO/IEC 10367.
const LATIN_SUPPLEMENT: [char; 96] = [
    '\0', '\0', 'Ā', 'Ĉ', 'Ċ', '\0', 'Ė', 'Ē', 'Ĝ', '‘', '“', '™', '←', '↑', '→', '↓', '\0', '\0',
    'ā', 'ĉ', 'ċ', 'ð', 'ė', 'ē', 'ĝ', '’', '”', '♪', '⅛', '⅜', '⅝', '⅞', '\0', 'Ğ', 'Ġ', 'Ģ', 'Ĥ',
    'Ħ', 'Ĩ', 'İ', 'Ī', 'Į', 'Ĳ', 'Ĵ', 'Ķ', 'Ļ', 'Ŀ', 'Ņ', '―', 'Ŋ', 'Ō', 'Œ', 'Ŗ', 'Ŝ', 'Ŧ', 'Þ',
    'Ũ', 'Ŭ', 'Ū', 'Ų', 'Ŵ', 'Ý', 'Ŷ', 'Ÿ', '\u{2126}', 'ğ', 'ġ', 'ģ', 'ĥ', 'ħ', 'ĩ', 'ı', 'ī',
    'į', 'ĳ', 'ĵ', 'ķ', 'ļ', 'ŀ', 'ņ', 'ĸ', 'ŋ', 'ō', 'œ', 'ŗ', 'ŝ', 'ŧ', 'þ', 'ũ', 'ŭ', 'ū', 'ų',
    'ŵ', 'ý', 'ŷ', 'ŉ',
];

// ISO-IR 155 assigns heavy single lines at 4/0–4/10 and an upper half block at 4/11.
const BOX_DRAWING: [char; 96] = {
    let mut table = ['\0'; 96];
    let assigned = [
        '┃', '━', '┏', '┓', '┗', '┛', '┣', '┫', '┳', '┻', '╋', '▀', '▄', '█', '▪', '\0', '│', '─',
        '┌', '┐', '└', '┘', '├', '┤', '┬', '┴', '┼', '░', '▒', '▓',
    ];
    let mut index = 0;
    while index < assigned.len() {
        table[0x20 + index] = assigned[index];
        index += 1;
    }
    table
};

// ISO-IR 166 uses TIS 620-2533 with NO-BREAK SPACE at position 2/00.
const THAI: [char; 96] = {
    let mut table = ['\0'; 96];
    table[0] = '\u{a0}';
    let mut index = 1;
    while index < 92 {
        if index <= 58 || index >= 63 {
            table[index] = char::from_u32(0x0e00 + index as u32).unwrap();
        }
        index += 1;
    }
    table
};

const fn latin1_with_replacements(replacements: &[(u8, char)]) -> [char; 96] {
    let mut table = ['\0'; 96];
    let mut index = 0;
    while index < table.len() {
        table[index] = (0xa0 + index as u8) as char;
        index += 1;
    }
    let mut index = 0;
    while index < replacements.len() {
        let (byte, character) = replacements[index];
        table[(byte - 0xa0) as usize] = character;
        index += 1;
    }
    table
}

// ISO-IR 158 complements Latin-6. RFC 1345 maps HIGH OGONEK to U+02BF.
const SAMI_SUPPLEMENT: [char; 96] = {
    let mut table = ['\0'; 96];
    table[0] = '´';
    table[0x10] = 'ʿ';
    let uppercase: [char; 16] = [
        'Ă', 'À', 'Ǟ', 'Ǡ', 'Ǣ', 'Ĕ', 'È', 'Ǥ', 'Ǧ', 'Ǩ', 'Ŏ', 'Ò', 'Ǫ', 'Ǭ', 'Ʒ', 'Ǯ',
    ];
    let lowercase: [char; 16] = [
        'ă', 'à', 'ǟ', 'ǡ', 'ǣ', 'ĕ', 'è', 'ǥ', 'ǧ', 'ǩ', 'ŏ', 'ò', 'ǫ', 'ǭ', 'ʒ', 'ǯ',
    ];
    let mut index = 0;
    while index < uppercase.len() {
        table[0x20 + index] = uppercase[index];
        table[0x40 + index] = lowercase[index];
        index += 1;
    }
    table
};

// ISO-IR 182 replaces thirteen Latin-1 characters with Welsh letters.
const WELSH: [char; 96] = latin1_with_replacements(&[
    (0xa8, 'Ẁ'),
    (0xaa, 'Ẃ'),
    (0xac, 'Ỳ'),
    (0xaf, 'Ÿ'),
    (0xb8, 'ẁ'),
    (0xba, 'ẃ'),
    (0xbc, 'ỳ'),
    (0xbd, 'Ẅ'),
    (0xbe, 'ẅ'),
    (0xd0, 'Ŵ'),
    (0xde, 'Ŷ'),
    (0xf0, 'ŵ'),
    (0xfe, 'ŷ'),
]);

// ISO-IR 197 replaces these positions of the ISO-IR 100 supplementary set.
const SAMI: [char; 96] = latin1_with_replacements(&[
    (0xa1, 'Č'),
    (0xa2, 'č'),
    (0xa3, 'Đ'),
    (0xa4, 'đ'),
    (0xa5, 'Ǥ'),
    (0xa6, 'ǥ'),
    (0xa8, 'Ǧ'),
    (0xaa, 'ǧ'),
    (0xac, 'Ǩ'),
    (0xae, 'ǩ'),
    (0xaf, 'Ŋ'),
    (0xb1, 'ŋ'),
    (0xb2, 'Š'),
    (0xb3, 'š'),
    (0xb4, '´'),
    (0xb5, 'Ŧ'),
    (0xb8, 'ŧ'),
    (0xb9, 'Ž'),
    (0xba, 'ž'),
    (0xbc, 'Ʒ'),
    (0xbd, 'ʒ'),
    (0xbe, 'Ǯ'),
    (0xbf, 'ǯ'),
]);

// ISO-IR 209 adds H with caron for Finnish Romani at the quotation marks.
const SAMI_ROMANI: [char; 96] = {
    let mut table = SAMI;
    table[0xab - 0xa0] = 'Ȟ';
    table[0xbb - 0xa0] = 'ȟ';
    table
};

// ISO-IR 226 (SR 14111:1998), also published as ISO 8859-16 (Latin-10).
const ROMANIAN: [char; 96] = [
    '\u{a0}', 'Ą', 'ą', 'Ł', '€', '„', 'Š', '§', 'š', '©', 'Ș', '«', 'Ź', '\u{ad}', 'ź', 'Ż', '°',
    '±', 'Č', 'ł', 'Ž', '”', '¶', '·', 'ž', 'č', 'ș', '»', 'Œ', 'œ', 'Ÿ', 'ż', 'À', 'Á', 'Â', 'Ă',
    'Ä', 'Ć', 'Æ', 'Ç', 'È', 'É', 'Ê', 'Ë', 'Ì', 'Í', 'Î', 'Ï', 'Đ', 'Ń', 'Ò', 'Ó', 'Ô', 'Ő', 'Ö',
    'Ś', 'Ű', 'Ù', 'Ú', 'Û', 'Ü', 'Ę', 'Ț', 'ß', 'à', 'á', 'â', 'ă', 'ä', 'ć', 'æ', 'ç', 'è', 'é',
    'ê', 'ë', 'ì', 'í', 'î', 'ï', 'đ', 'ń', 'ò', 'ó', 'ô', 'ő', 'ö', 'ś', 'ű', 'ù', 'ú', 'û', 'ü',
    'ę', 'ț', 'ÿ',
];
