//! Actual focal length from documented Nikon LensData layouts.

use super::{
    Kind, Row, Selection, Tiff,
    cipher::{Cipher, SerialFormat},
};

pub(super) const TAG: u16 = 0x0098;
const MASK_START: usize = 4;

enum Layout {
    PlainF,
    Masked(Masked),
}

enum Masked {
    F { focal_at: usize },
    Z,
}

impl Layout {
    fn from_version(version: &[u8]) -> Option<Self> {
        // ExifTool Nikon LensData01, LensData0204 and LensData0800.
        Some(match version {
            b"0101" => Self::PlainF,
            b"0201" | b"0202" | b"0203" => Self::Masked(Masked::F { focal_at: 0x0a }),
            b"0204" => Self::Masked(Masked::F { focal_at: 0x0b }),
            b"0800" | b"0801" | b"0802" => Self::Masked(Masked::Z),
            _ => return None,
        })
    }
}

pub(super) fn read_focal_length<E>(
    note: &mut Tiff<'_, impl FnMut(u64, &mut [u8]) -> Result<(), E>>,
    records: &Selection,
) -> Result<Option<f64>, E> {
    let Some(row) = records
        .unique_complete(TAG)
        .filter(|row| row.kind() == Kind::Undefined)
    else {
        return Ok(None);
    };
    let Some(layout) = note
        .read_field_range(&row, 0, 4)?
        .and_then(Layout::from_version)
    else {
        return Ok(None);
    };
    let Layout::Masked(layout) = layout else {
        return Ok(read_bytes::<1, _>(note, &row, 0x0a)?.map(|[code]| log_focal(code)));
    };
    let Some(cipher) = Cipher::read(note, records, SerialFormat::Decimal)? else {
        return Ok(None);
    };
    match layout {
        Masked::F { focal_at } => {
            let Some(mut bytes) = read_bytes::<1, _>(note, &row, focal_at)? else {
                return Ok(None);
            };
            cipher.unmask(focal_at - MASK_START, &mut bytes);
            Ok(Some(log_focal(bytes[0])))
        }
        Masked::Z => z_focal(note, &row, &cipher),
    }
}

fn z_focal<E>(
    note: &mut Tiff<'_, impl FnMut(u64, &mut [u8]) -> Result<(), E>>,
    row: &Row,
    cipher: &Cipher,
) -> Result<Option<f64>, E> {
    const Z_START: usize = 0x30;
    const Z_FOCAL: usize = 0x3c - Z_START;
    const F_FOCAL: usize = 0x0c - MASK_START;
    // Z records store current focal length in millimetres as a little-endian
    // word even within a big-endian MakerNote. A blank block has no reading.
    if let Some(mut bytes) = read_bytes::<16, _>(note, row, Z_START)? {
        cipher.unmask(Z_START - MASK_START, &mut bytes);
        let mm = u16::from_le_bytes([bytes[Z_FOCAL], bytes[Z_FOCAL + 1]]);
        if mm != 0 {
            return Ok(Some(f64::from(mm)));
        }
    }
    if let Some(mut legacy) = read_bytes::<16, _>(note, row, MASK_START)? {
        cipher.unmask(0, &mut legacy);
        if legacy.iter().any(|&byte| byte != 0) {
            return Ok(Some(log_focal(legacy[F_FOCAL])));
        }
    }
    Ok(None)
}

fn read_bytes<const N: usize, E>(
    note: &mut Tiff<'_, impl FnMut(u64, &mut [u8]) -> Result<(), E>>,
    row: &Row,
    at: usize,
) -> Result<Option<[u8; N]>, E> {
    Ok(note
        .read_field_range(row, at, N)?
        .and_then(<[u8]>::first_chunk::<N>)
        .copied())
}

fn log_focal(code: u8) -> f64 {
    5.0 * (f64::from(code) / 24.0).exp2()
}
