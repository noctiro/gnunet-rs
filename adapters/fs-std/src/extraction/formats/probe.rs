//! Standalone format identification and transfer of the remaining read budget.

use super::{Format, INITIAL_PREFIX_BYTES, Input, raster};

const WHOLE_FILE_PREFIX_MAX: u64 = 4096;

pub(in crate::extraction) struct Probe<'a> {
    pub(in crate::extraction) detection: Detection,
    pub(in crate::extraction) prefix: &'a [u8],
    pub(in crate::extraction) scratch: &'a mut [u8],
}

pub(in crate::extraction) enum Detection {
    Structured(Format),
    Binary(&'static [u8]),
    Unknown,
}

impl<'a> Probe<'a> {
    pub(in crate::extraction) fn read<E>(
        buffer: &'a mut [u8],
        extent: u64,
        mut read: impl FnMut(u64, &mut [u8]) -> Result<(), E>,
    ) -> Result<Self, E> {
        let prefix_limit = extent.min(buffer.len() as u64) as usize;
        let mut filled = if extent <= WHOLE_FILE_PREFIX_MAX && extent == prefix_limit as u64 {
            prefix_limit
        } else {
            prefix_limit.min(INITIAL_PREFIX_BYTES)
        };
        read(0, &mut buffer[..filled])?;
        loop {
            let length = Format::identification_len(&buffer[..filled], prefix_limit);
            if length <= filled {
                break;
            }
            read(filled as u64, &mut buffer[filled..length])?;
            filled = length;
        }

        let mut budget = buffer.len();
        let detection = if let Some(format) = Format::detect(&buffer[..filled]) {
            Detection::Structured(format)
        } else if let Some(mime) = binary_mime(&buffer[..filled]) {
            Detection::Binary(mime)
        } else {
            let (prefix, scratch) = buffer.split_at_mut(filled);
            let mut input = Input::new(prefix, extent, scratch, &mut read);
            let profile = raster::Profile::confirm(&mut input)?;
            budget = filled + input.unread_bytes();
            profile.map_or(Detection::Unknown, |profile| {
                Detection::Structured(Format::HeaderlessRaster(profile))
            })
        };

        if matches!(
            detection,
            Detection::Unknown | Detection::Structured(Format::Id3)
        ) {
            let length = prefix_limit.min(budget);
            if length > filled {
                read(filled as u64, &mut buffer[filled..length])?;
                filled = length;
            }
        }

        let (prefix, scratch) = buffer[..budget].split_at_mut(filled);
        Ok(Self {
            detection,
            prefix,
            scratch,
        })
    }
}

fn binary_mime(prefix: &[u8]) -> Option<&'static [u8]> {
    const TYPES: &[(&[u8], &[u8])] = &[
        (b"OggS", b"application/ogg"),
        (b"fLaC", b"audio/flac"),
        (b"PK\x03\x04", b"application/zip"),
        (b"\x1f\x8b", b"application/gzip"),
        (b"\x7fELF", b"application/x-executable"),
    ];
    TYPES
        .iter()
        .find_map(|(signature, mime)| prefix.starts_with(signature).then_some(*mime))
}
