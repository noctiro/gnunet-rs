//! ISO-IR 91–96 (JIS C 6229:1984) and 98 (ISO 2033:1983 E-13B).

use super::{ascii, range, replace};

pub(super) fn designated(suffix: &[u8]) -> Option<&'static [char; 94]> {
    Some(match suffix {
        b"m" => &OCR_A,
        b"n" => &OCR_B,
        b"o" => &OCR_B_SUPPLEMENT,
        b"p" => &OCR_HAND,
        b"q" => &OCR_HAND_SUPPLEMENT,
        b"r" => &OCR_KANA,
        b"s" => &E13B,
        _ => return None,
    })
}

const EMPTY: [char; 94] = ['\0'; 94];

const fn through(mut table: [char; 94], last: u8) -> [char; 94] {
    let mut position = (last - b'!' + 1) as usize;
    while position < table.len() {
        table[position] = '\0';
        position += 1;
    }
    table
}

const OCR_A: [char; 94] = replace(
    through(ascii(), b'_'),
    &[
        (b'!', '\0'),
        (b'#', '£'),
        (b'<', '⑀'),
        (b'>', '⑁'),
        (b'@', '\0'),
        (b'[', '\0'),
        (b'\\', '¥'),
        (b']', '⑂'),
        (b'|', '⑃'),
    ],
);

// RFC 1345 lists U+2329 and U+232A, canonically equivalent to U+3008 and U+3009.
const OCR_B: [char; 94] = replace(
    ascii(),
    &[
        (b'[', '〈'),
        (b'\\', '¥'),
        (b']', '〉'),
        (b'`', '\0'),
        (b'~', '\0'),
    ],
);
const OCR_B_SUPPLEMENT: [char; 94] = replace(
    EMPTY,
    &[(b'#', '£'), (b'$', '¤'), (b'%', '\\'), (b'\'', '§')],
);
const OCR_HAND: [char; 94] = replace(through(OCR_B, b'_'), &[(b'|', '|')]);
const OCR_HAND_SUPPLEMENT: [char; 94] = replace(EMPTY, &[(b'%', '\\')]);

// OCR kana has its own positions and does not contain small kana. Its voice
// marks occupy distinct positions and are projected as spacing characters.
const OCR_KANA: [char; 94] = range(
    replace(EMPTY, &[(b'"', '「'), (b'#', '」'), (b'&', 'ヲ')]),
    b'0',
    &[
        'ー', 'ア', 'イ', 'ウ', 'エ', 'オ', 'カ', 'キ', 'ク', 'ケ', 'コ', 'サ', 'シ', 'ス', 'セ',
        'ソ', 'タ', 'チ', 'ツ', 'テ', 'ト', 'ナ', 'ニ', 'ヌ', 'ネ', 'ノ', 'ハ', 'ヒ', 'フ', 'ヘ',
        'ホ', 'マ', 'ミ', 'ム', 'メ', 'モ', 'ヤ', 'ユ', 'ヨ', 'ラ', 'リ', 'ル', 'レ', 'ロ', 'ワ',
        'ン', '゛', '゜',
    ],
);

const E13B: [char; 94] = range(
    EMPTY,
    b'0',
    &[
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '⑆', '⑇', '⑈', '⑉',
    ],
);
