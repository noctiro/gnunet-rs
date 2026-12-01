//! Unicode projection of the Chinese communication graphics registered as ISO-IR 165.

use super::Position94;

const FIRST_CODE: u8 = 0x21;
const ROW_WIDTH: usize = 94;
const TABLE_BYTES: usize = ROW_WIDTH * ROW_WIDTH * size_of::<u16>();

// ISO-IR-165-NOTICE.txt describes the source, corrections and unmapped graphics.
static TABLE: &[u8; TABLE_BYTES] = include_bytes!("isoir165.bin");

pub(super) fn character(Position94 { row, cell }: Position94) -> Option<char> {
    let index = usize::from(row - FIRST_CODE) * ROW_WIDTH + usize::from(cell - FIRST_CODE);
    let scalar = u16::from_le_bytes(*TABLE.as_chunks().0.get(index)?);
    if scalar == 0 {
        // The registered background patterns each occupy one graphic cell.
        // A blank preserves that position and separates surrounding words.
        return matches!((row, cell), (0x26, 0x5c..=0x71)).then_some(' ');
    }
    char::from_u32(u32::from(scalar))
}
