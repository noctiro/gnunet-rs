//! Nikon MakerNote headers, bounded embedded TIFF and RAW identification data.

use super::super::{Kind, ProfileKind, Row, Selection, Tiff};
use super::{CaptureFields, Fields, ISO_SPEED, WHITE_BALANCE, emit_selection};
use crate::extraction::formats::camera::{FOCAL_LENGTH, focal_length_mm};

mod balance;
mod cipher;
mod lens;

#[cfg(test)]
mod tests;

const TIFF_OFFSET: u64 = 10;
const NRW_DATA: u16 = 0x0014;
const NRW_SIGNATURE: &[u8] = b"NRW ";
const ISO_INFO: u16 = 0x0025;
const ISO_INFO_BYTES: u64 = 14;

pub(in crate::extraction::formats::tiff) enum Header {
    Bare,
    ParentRelative,
    Embedded,
}

impl Header {
    pub(in crate::extraction::formats::tiff) fn parse(header: &[u8]) -> Option<Self> {
        match header.strip_prefix(b"Nikon\0") {
            Some([1, ..]) => Some(Self::ParentRelative),
            Some([2, ..]) => Some(Self::Embedded),
            Some(_) => None,
            None => Some(Self::Bare),
        }
    }
}

fn open_embedded<'reader, E, Read: FnMut(u64, &mut [u8]) -> Result<(), E>>(
    tiff: &'reader mut Tiff<'_, Read>,
    row: Row,
) -> Result<Option<Tiff<'reader, &'reader mut Read>>, E> {
    let Some(section) = tiff.section_for_field_from(row, TIFF_OFFSET) else {
        return Ok(None);
    };
    Tiff::open(section, ProfileKind::Embedded)
}

fn read_records<E>(
    note: &mut Tiff<'_, impl FnMut(u64, &mut [u8]) -> Result<(), E>>,
    accepts: impl Fn(u16) -> bool,
) -> Result<Option<Selection>, E> {
    let Some(directory) = note.directory(note.first_offset())? else {
        return Ok(None);
    };
    Selection::read_directory(note, directory.with_trailing_values(), accepts)
}

pub(super) fn visit_embedded<E>(
    tiff: &mut Tiff<'_, impl FnMut(u64, &mut [u8]) -> Result<(), E>>,
    row: Row,
    mut observed: CaptureFields,
    limit: usize,
    emit: &mut impl FnMut(u32, &[u8]) -> Result<(), E>,
) -> Result<(), E> {
    let Some(mut note) = open_embedded(tiff, row)? else {
        return Ok(());
    };
    let fields = Fields::NikonAscii;
    let Some(records) = read_records(&mut note, |tag| {
        fields
            .field(tag)
            .is_some_and(|(kind, _)| kind != ISO_SPEED || !observed.iso)
            || (tag == ISO_INFO && !observed.iso)
            || balance::is_field(tag)
            || (tag == lens::TAG && !observed.focal_length)
            || cipher::is_key_field(tag)
    })?
    else {
        return Ok(());
    };
    emit_selection(&mut note, &records, fields, limit, &mut |kind, value| {
        observed.observe(kind);
        emit(kind, value)
    })?;

    // Nikon's logarithmic ISOInfo reading is less precise than the direct
    // reading in EXIF or in the MakerNote. Its second reading is separate.
    if !observed.iso
        && let Some(info) = records
            .unique_complete(ISO_INFO)
            .filter(|row| row.kind() == Kind::Undefined && row.count() == ISO_INFO_BYTES)
        && let Some([coded]) = note.read_field_range(&info, 0, 1)?
    {
        // The complete one-byte input range rounds to positive u32 values.
        let iso = (100.0 * (f64::from(*coded) / 12.0 - 5.0).exp2()).round() as u32;
        let iso = iso.to_string();
        if iso.len() <= limit {
            emit(ISO_SPEED, iso.as_bytes())?;
        }
    }
    if let Some(gains) = balance::read(&mut note, &records)? {
        let text = gains.to_string();
        if text.len() <= limit {
            emit(WHITE_BALANCE, text.as_bytes())?;
        }
    }
    if !observed.focal_length
        && let Some(mm) = lens::read_focal_length(&mut note, &records)?
        && let Some(text) = focal_length_mm(mm)
        && text.len() <= limit
    {
        emit(FOCAL_LENGTH, text.as_bytes())?;
    }
    Ok(())
}

/// Identifies RAW-capable Nikon MakerNotes and their NRW-specific color data.
pub(in crate::extraction::formats::tiff) fn raw_identity<E>(
    tiff: &mut Tiff<'_, impl FnMut(u64, &mut [u8]) -> Result<(), E>>,
    row: Row,
) -> Result<Option<RawIdentity>, E> {
    if row.kind() != Kind::Undefined {
        return Ok(None);
    }
    let Some(header) = tiff.read_field_range(&row, 0, 7)?.and_then(Header::parse) else {
        return Ok(None);
    };
    match header {
        Header::Bare => Ok(None),
        Header::ParentRelative => {
            // Type 2 uses its containing TIFF's offsets and byte order.
            let order = tiff.byte_order();
            Ok(tiff
                .parent_relative_maker(row, 8, order, super::DirectoryTail::RowsOnly)?
                .map(|_| RawIdentity::Nikon))
        }
        Header::Embedded => {
            let Some(mut note) = open_embedded(tiff, row)? else {
                return Ok(None);
            };
            let Some(fields) = read_records(&mut note, |tag| tag == NRW_DATA)? else {
                return Ok(None);
            };
            let Some(row) = fields
                .unique_complete(NRW_DATA)
                .filter(|row| matches!(row.kind(), Kind::Undefined | Kind::Byte))
            else {
                return Ok(Some(RawIdentity::Nikon));
            };
            let prefix = note.read_field_range(&row, 0, NRW_SIGNATURE.len())?;
            Ok(Some(if prefix == Some(NRW_SIGNATURE) {
                RawIdentity::Nrw
            } else {
                RawIdentity::Nikon
            }))
        }
    }
}

pub(in crate::extraction::formats::tiff) enum RawIdentity {
    Nikon,
    Nrw,
}
