//! Samsung Type 2 camera fields and Pentax-compatible MakerNote dispatch.

use super::{ByteOrder, CaptureFields, Kind, NoteLayout, Row, Selection, Tiff, pentax};
use crate::extraction::formats::camera;
use profile::{FocalLengthScale, RawProfile, RawVersion};

mod profile;
pub(super) use profile::Model;

#[cfg(test)]
mod tests;

const DEVICE_TYPE: u16 = 0x0002;
const MODEL_ID: u16 = 0x0003;
const RAW_VERSION: u16 = 0xa000;
const FIRMWARE_NAME: u16 = 0xa001;
const EXPOSURE_BIAS: u16 = 0xa013;
const ISO: u16 = 0xa014;
const EXPOSURE_TIME: u16 = 0xa018;
const F_NUMBER: u16 = 0xa019;
const FOCAL_LENGTH_35MM_TAG: u16 = 0xa01a;

pub(super) struct Note {
    order: ByteOrder,
    model: Model,
}

pub(super) fn layout(header: &[u8], model: Model) -> Option<NoteLayout> {
    if let Some(layout) = pentax::layout(header) {
        return Some(layout);
    }
    // The first IFD row identifies the Samsung Type 2 layout and its order.
    let order = match header {
        [
            0,
            1..=u8::MAX,
            0,
            1,
            0,
            7,
            0,
            0,
            0,
            4,
            b'0',
            b'1',
            b'0',
            b'0',
            ..,
        ] => ByteOrder::Big,
        [
            1..=u8::MAX,
            0,
            1,
            0,
            7,
            0,
            4,
            0,
            0,
            0,
            b'0',
            b'1',
            b'0',
            b'0',
            ..,
        ] => ByteOrder::Little,
        _ => return None,
    };
    Some(NoteLayout::Samsung(Note { order, model }))
}

impl Note {
    pub(super) fn visit<E>(
        self,
        tiff: &mut Tiff<'_, impl FnMut(u64, &mut [u8]) -> Result<(), E>>,
        row: Row,
        observed: CaptureFields,
        limit: usize,
        emit: &mut impl FnMut(u32, &[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        let candidate = self.model.raw_profile();
        let needs_focal =
            !observed.focal_length_35mm && candidate.is_some_and(|profile| profile.focal.is_some());
        let needs_external = candidate.is_some()
            && !(observed.exposure && observed.aperture && observed.exposure_bias);
        let candidate = candidate.filter(|_| needs_focal || needs_external);
        if observed.iso && candidate.is_none() {
            return Ok(());
        }
        // Supported SRW profiles use MakerNote-relative external offsets.
        let Some(input) = tiff.section_for_field(row) else {
            return Ok(());
        };
        let Some(mut maker) = Tiff::open_classic_ifd(input, self.order, 0, 0) else {
            return Ok(());
        };
        let Some(directory) = maker.directory(0)? else {
            return Ok(());
        };
        let values_start = directory.encoded_end();
        let Some(selection) = Selection::read_directory(&mut maker, directory, |tag| match tag {
            ISO => !observed.iso,
            FOCAL_LENGTH_35MM_TAG => needs_focal,
            DEVICE_TYPE | MODEL_ID | RAW_VERSION | FIRMWARE_NAME => candidate.is_some(),
            EXPOSURE_BIAS => needs_external && !observed.exposure_bias,
            EXPOSURE_TIME => needs_external && !observed.exposure,
            F_NUMBER => needs_external && !observed.aperture,
            _ => false,
        })?
        else {
            return Ok(());
        };
        let mut note = NoteFields {
            maker,
            selection,
            values_start,
        };
        if let Some(iso) = note.inline_long(ISO)?.filter(|&iso| iso != 0) {
            emit_text(camera::ISO_SPEED, &iso.to_string(), limit, emit)?;
        }
        if let Some(candidate) = candidate
            && let Some(qualified) = note.admit(candidate)?
        {
            qualified.emit_capture(limit, emit)?;
        }
        Ok(())
    }
}

struct NoteFields<'input, Read> {
    maker: Tiff<'input, Read>,
    selection: Selection,
    values_start: u64,
}

impl<'input, E, Read> NoteFields<'input, Read>
where
    Read: FnMut(u64, &mut [u8]) -> Result<(), E>,
{
    fn at(&self, tag: u16, kind: Kind) -> Option<Row> {
        self.selection
            .unique_complete(tag)
            .filter(|row| row.kind() == kind)
    }

    fn external(&self, tag: u16, kind: Kind) -> Option<Row> {
        self.at(tag, kind)
            .filter(|row| row.external_at_or_after(self.values_start))
    }

    fn inline_long(&mut self, tag: u16) -> Result<Option<u64>, E> {
        let Some(row) = self.at(tag, Kind::Long).filter(|row| row.count() == 1) else {
            return Ok(None);
        };
        Ok(self
            .maker
            .read_field(&row)?
            .and_then(|entry| entry.unsigned(0)))
    }

    fn emit_focal(
        &mut self,
        scale: FocalLengthScale,
        limit: usize,
        emit: &mut impl FnMut(u32, &[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        if let Some(value) = self.inline_long(FOCAL_LENGTH_35MM_TAG)? {
            emit_text(camera::FOCAL_LENGTH_35MM, &scale.format(value), limit, emit)?;
        }
        Ok(())
    }

    fn admit(&mut self, profile: RawProfile) -> Result<Option<QualifiedRaw<'_, 'input, Read>>, E> {
        if self.inline_long(DEVICE_TYPE)? != Some(profile.device)
            || !self
                .inline_long(MODEL_ID)?
                .is_some_and(|id| profile.ids.contains(&id))
            || !self.matches_version(profile.version)?
        {
            return Ok(None);
        }
        let Some(firmware) = self
            .external(FIRMWARE_NAME, Kind::Ascii)
            .filter(|row| row.count() == 30)
        else {
            return Ok(None);
        };
        let accepted = self
            .maker
            .read_field(&firmware)?
            .is_some_and(|entry| profile.firmware.accepts(entry.bytes()));
        Ok(accepted.then_some(QualifiedRaw {
            note: self,
            profile,
        }))
    }

    fn matches_version(&mut self, version: RawVersion) -> Result<bool, E> {
        match version {
            RawVersion::NotRequired => Ok(true),
            RawVersion::Inline0100 => {
                let Some(row) = self
                    .at(RAW_VERSION, Kind::Undefined)
                    .filter(|row| row.count() == 4)
                else {
                    return Ok(false);
                };
                Ok(self
                    .maker
                    .read_field(&row)?
                    .is_some_and(|entry| entry.bytes() == b"0100"))
            }
            RawVersion::Rational100 => {
                let Some(row) = self
                    .external(RAW_VERSION, Kind::Rational)
                    .filter(|row| row.count() == 1)
                else {
                    return Ok(false);
                };
                Ok(self
                    .maker
                    .read_field(&row)?
                    .and_then(|entry| entry.rational(0))
                    .is_some_and(|value| value.numerator == 100 && value.denominator.get() == 100))
            }
        }
    }
}

struct QualifiedRaw<'note, 'input, Read> {
    note: &'note mut NoteFields<'input, Read>,
    profile: RawProfile,
}

impl<E, Read> QualifiedRaw<'_, '_, Read>
where
    Read: FnMut(u64, &mut [u8]) -> Result<(), E>,
{
    fn emit_capture(
        mut self,
        limit: usize,
        emit: &mut impl FnMut(u32, &[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        if let Some(scale) = self.profile.focal {
            self.note.emit_focal(scale, limit, emit)?;
        }
        if let Some(bias) = self.rational(EXPOSURE_BIAS, Kind::SRational)?
            && self.profile.accepts_bias(bias)
        {
            emit_text(camera::EXPOSURE_BIAS, &bias.exposure_bias(), limit, emit)?;
        }
        if let Some(value) = self
            .rational(EXPOSURE_TIME, Kind::Rational)?
            .and_then(camera::Rational::exposure)
        {
            emit_text(camera::EXPOSURE, &value, limit, emit)?;
        }
        if let Some(value) = self
            .rational(F_NUMBER, Kind::Rational)?
            .and_then(camera::Rational::aperture)
        {
            emit_text(camera::APERTURE, &value, limit, emit)?;
        }
        Ok(())
    }

    fn rational(&mut self, tag: u16, kind: Kind) -> Result<Option<camera::Rational>, E> {
        // Some SRW variants store paired fields. The first rational belongs
        // to this tag; the second can overlap the following tag's first value.
        let Some(row) = self
            .note
            .external(tag, kind)
            .filter(|row| matches!(row.count(), 1 | 2))
        else {
            return Ok(None);
        };
        Ok(self
            .note
            .maker
            .read_field(&row)?
            .and_then(|entry| entry.rational(0)))
    }
}

fn emit_text<E>(
    kind: u32,
    value: &str,
    limit: usize,
    emit: &mut impl FnMut(u32, &[u8]) -> Result<(), E>,
) -> Result<(), E> {
    if value.len() <= limit {
        emit(kind, value.as_bytes())?;
    }
    Ok(())
}
