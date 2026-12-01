//! Structural metadata for the Minolta RD-175's headerless raster.

use super::Input;

const PREFIX_BYTES: u64 = 512;
const ROW_BYTES: usize = 768;
const ROW_COUNT: u64 = 1482;
const FILE_BYTES: u64 = PREFIX_BYTES + ROW_COUNT * ROW_BYTES as u64;
const FOOTER_ROWS: usize = 5;
const FOOTER_BYTES: usize = FOOTER_ROWS * ROW_BYTES;

pub(super) fn matches<E>(
    input: &mut Input<'_, impl FnMut(u64, &mut [u8]) -> Result<(), E>>,
) -> Result<bool, E> {
    if input.extent != FILE_BYTES {
        return Ok(false);
    }
    let Some(footer) = input.range(FILE_BYTES - FOOTER_BYTES as u64, FOOTER_BYTES)? else {
        return Ok(false);
    };
    // The sensor layout skips stored rows 1477 and 1479. A third
    // reserved row follows the last image row to pad the raster.
    let ([reserved1, image1, reserved2, image2, padding], []) = footer.as_chunks::<ROW_BYTES>()
    else {
        return Ok(false);
    };
    Ok([reserved1, reserved2, padding]
        .into_iter()
        .all(|row| row.iter().all(|&byte| byte == 0))
        && [image1, image2]
            .into_iter()
            .all(|row| row.iter().any(|&byte| byte != 0)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extraction::formats::{Detection, Format, Probe};

    const EXTENT: u64 = 1_138_688;
    const FOOTER_OFFSET: u64 = 1_134_848;
    const BUDGET: usize = 4096;
    const HEADER: &[u8] = b"\0\0\x21\x04\x26\0\x11\x19";

    struct Image {
        extent: u64,
        header: &'static [u8],
        footer: [u8; 3840],
    }

    impl Image {
        fn new() -> Self {
            let mut footer = [0; 3840];
            footer[768] = 1;
            footer[3 * 768 + 9] = 7;
            Self {
                extent: EXTENT,
                header: HEADER,
                footer,
            }
        }

        fn probe<'a>(
            &self,
            buffer: &'a mut [u8],
            reads: &mut Vec<(u64, usize)>,
        ) -> Result<Probe<'a>, &'static str> {
            Probe::read(buffer, self.extent, |offset, output| {
                reads.push((offset, output.len()));
                if offset + output.len() as u64 > self.extent {
                    return Err("read outside file");
                }
                if offset == FOOTER_OFFSET && output.len() == self.footer.len() {
                    output.copy_from_slice(&self.footer);
                } else if offset < BUDGET as u64 {
                    output.fill(0);
                    if let Some(tail) = self.header.get(offset as usize..) {
                        let length = output.len().min(tail.len());
                        output[..length].copy_from_slice(&tail[..length]);
                    }
                } else {
                    return Err("unexpected read");
                }
                Ok(())
            })
        }
    }

    #[test]
    fn extracts_metadata_with_one_sparse_read() -> Result<(), String> {
        let mut buffer = [0; BUDGET];
        let mut reads = Vec::new();
        let probe = Image::new().probe(&mut buffer, &mut reads)?;
        let Detection::Structured(format @ Format::HeaderlessRaster(_)) = probe.detection else {
            return Err("unrecognized interleaved raster".into());
        };
        if reads != [(0, 8), (FOOTER_OFFSET, 3840)] || probe.scratch.len() != BUDGET - 8 - 3840 {
            return Err(format!(
                "unexpected Minolta reads: {reads:?}, {} scratch bytes left",
                probe.scratch.len()
            ));
        }

        let input = Input::new(probe.prefix, EXTENT, probe.scratch, |_, _| {
            Err("unexpected metadata read")
        });
        let mut fields = Vec::new();
        format.visit_text(input, 128, &mut |kind, bytes| {
            fields.push((kind, bytes.to_vec()));
            Ok(())
        })?;
        if fields
            != [
                (1, b"image/x-dcraw".to_vec()),
                (112, b"1534x986".to_vec()),
                (95, b"Minolta".to_vec()),
                (96, b"RD-175".to_vec()),
            ]
        {
            return Err(format!("unexpected Minolta metadata: {fields:?}"));
        }
        Ok(())
    }

    #[test]
    fn rejects_other_file_extents_without_reading_the_footer() -> Result<(), String> {
        let mut image = Image::new();
        let mut buffer = [0; BUDGET];
        for extent in [EXTENT - 1, EXTENT + 1] {
            image.extent = extent;
            let mut reads = Vec::new();
            let probe = image.probe(&mut buffer, &mut reads)?;
            if !matches!(probe.detection, Detection::Unknown) {
                return Err(format!("unexpected Minolta detection at extent {extent}"));
            }
            if reads != [(0, 8), (8, BUDGET - 8)] {
                return Err(format!(
                    "unexpected reads at Minolta extent {extent}: {reads:?}"
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn rejects_wrong_footer_and_charges_the_read_before_fallback() -> Result<(), String> {
        let mut buffer = [0; BUDGET];
        for blank in [false, true] {
            let mut image = Image::new();
            if blank {
                image.footer.fill(0);
            } else {
                image.footer[2 * 768 + 511] = 2;
            }
            let mut reads = Vec::new();
            let probe = image.probe(&mut buffer, &mut reads)?;
            if !matches!(probe.detection, Detection::Unknown) {
                return Err(format!(
                    "unexpected Minolta detection with blank footer: {blank}"
                ));
            }
            if reads != [(0, 8), (FOOTER_OFFSET, 3840), (8, 248)]
                || probe.prefix.len() != 256
                || !probe.scratch.is_empty()
            {
                return Err(format!(
                    "unexpected fallback with blank footer {blank}: {reads:?}, {} prefix bytes and {} scratch bytes left",
                    probe.prefix.len(),
                    probe.scratch.len()
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn does_not_start_a_footer_read_that_exceeds_the_budget() -> Result<(), String> {
        let mut buffer = [0; 3847];
        let mut reads = Vec::new();
        let probe = Image::new().probe(&mut buffer, &mut reads)?;
        if !matches!(probe.detection, Detection::Unknown) {
            return Err("unexpected Minolta detection with insufficient budget".into());
        }
        if reads != [(0, 8), (8, 3839)] {
            return Err(format!(
                "unexpected Minolta reads with insufficient budget: {reads:?}"
            ));
        }
        Ok(())
    }

    #[test]
    fn known_signatures_take_priority_over_a_matching_footer() -> Result<(), String> {
        let mut image = Image::new();
        let mut buffer = [0; BUDGET];
        let examples: &[(&[u8], &[u8], u64)] = &[
            (b"FUJIFILMCCD-RAW ", b"image/x-fuji-raf", 16),
            (
                b"\0\0\0\x01ftyp\0\0\0\0\0\0\0\x18avif\0\0\0\0",
                b"image/avif",
                64,
            ),
            (b"PK\x03\x04", b"application/zip", 8),
        ];
        for &(header, expected_mime, prefix_bytes) in examples {
            image.header = header;
            let mut reads = Vec::new();
            let probe = image.probe(&mut buffer, &mut reads)?;
            let mime = match probe.detection {
                Detection::Structured(format) => format.mime(),
                Detection::Binary(mime) => mime,
                Detection::Unknown => return Err(format!("missed known signature {header:?}")),
            };
            if mime != expected_mime {
                return Err(format!("unexpected MIME {mime:?} for signature {header:?}"));
            }
            if probe.prefix.len() as u64 != prefix_bytes
                || reads
                    .iter()
                    .any(|&(at, len)| at + len as u64 > prefix_bytes)
            {
                return Err(format!(
                    "unexpected reads for signature {header:?}: {reads:?}, {} prefix bytes",
                    probe.prefix.len()
                ));
            }
        }
        Ok(())
    }
}
