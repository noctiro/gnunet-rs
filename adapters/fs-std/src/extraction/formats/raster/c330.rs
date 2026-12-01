//! Kodak C330 YRGB identity from repeated row trailers at block boundaries.

use super::Input;

const STORED_WIDTH: u32 = 1232;
const TRAILER_PIXELS: u32 = 16;
pub(super) const WIDTH: u32 = STORED_WIDTH - TRAILER_PIXELS;
pub(super) const HEIGHT: u32 = 912;
const ROW_BYTES: u64 = STORED_WIDTH as u64 * 2;
const TRAILER_BYTES: usize = TRAILER_PIXELS as usize * 2;
const ROW_END_BYTES: usize = 2 * TRAILER_BYTES;
const COMPLETE_ROWS_BYTES: u64 = ROW_BYTES * HEIGHT as u64;
const WITH_PADDING_BYTES: u64 = COMPLETE_ROWS_BYTES * 3 / 2;
const WITNESS_BYTES: usize = 3 * 2 * ROW_END_BYTES;

pub(super) fn matches<E>(
    input: &mut Input<'_, impl FnMut(u64, &mut [u8]) -> Result<(), E>>,
) -> Result<bool, E> {
    // The 4:2:0 layout inserts 16 stored rows after each 32 image rows.
    // Its 64-image-row block therefore spans 96 stored rows.
    let rows_per_block = match input.extent {
        COMPLETE_ROWS_BYTES => 64,
        WITH_PADDING_BYTES => 96,
        _ => return Ok(false),
    };
    if input.unread_bytes() < WITNESS_BYTES {
        return Ok(false);
    }
    let Some(first) = RowEnd::read(input, 0)? else {
        return Ok(false);
    };
    let Some(second) = RowEnd::read(input, 1)? else {
        return Ok(false);
    };
    if first.trailer == second.trailer {
        return Ok(false);
    }

    // At a given row index within the block, trailers repeat byte-for-byte
    // even though the preceding pixels change. Check across the entire raster.
    let last_block = (input.extent / ROW_BYTES - 1) / rows_per_block;
    let mut varied_pixels = false;
    for block in [last_block / 2, last_block] {
        let row = block * rows_per_block;
        let Some(a) = RowEnd::read(input, row)? else {
            return Ok(false);
        };
        let Some(b) = RowEnd::read(input, row + 1)? else {
            return Ok(false);
        };
        if a.trailer != first.trailer || b.trailer != second.trailer {
            return Ok(false);
        }
        varied_pixels |= a.pixels != first.pixels || b.pixels != second.pixels;
    }
    Ok(varied_pixels)
}

struct RowEnd {
    pixels: [u8; TRAILER_BYTES],
    trailer: [u8; TRAILER_BYTES],
}

impl RowEnd {
    fn read<E>(
        input: &mut Input<'_, impl FnMut(u64, &mut [u8]) -> Result<(), E>>,
        row: u64,
    ) -> Result<Option<Self>, E> {
        let offset = (row + 1) * ROW_BYTES - ROW_END_BYTES as u64;
        Ok(input.range(offset, ROW_END_BYTES)?.and_then(|bytes| {
            let ([pixels, trailer], []) = bytes.as_chunks::<TRAILER_BYTES>() else {
                return None;
            };
            Some(Self {
                pixels: *pixels,
                trailer: *trailer,
            })
        }))
    }
}

#[cfg(test)]
mod tests {
    use crate::extraction::formats::{Detection, Format, Input, Probe};

    const BUDGET: usize = 4096;
    const COMPLETE_BYTES: u64 = 2_247_168;
    const PADDED_BYTES: u64 = 3_370_752;
    const PREFIX: &[u8; 8] = b"nii\x86ghf\x84";

    fn read_row_tail(
        offset: u64,
        output: &mut [u8],
        rows_per_block: u64,
        change: impl FnOnce(u64, &mut [u8; 64]),
    ) -> Result<(), &'static str> {
        if offset <= 8 {
            output.fill(0);
            if offset == 0 {
                output.copy_from_slice(PREFIX);
            }
            return Ok(());
        }
        let row_end = offset + 64;
        if !row_end.is_multiple_of(2464) {
            return Err("unaligned Kodak row probe");
        }
        let row = row_end / 2464 - 1;
        let data: &mut [u8; 64] = output.try_into().map_err(|_| "oversized Kodak probe")?;
        data[..32].fill((row / rows_per_block) as u8);
        data[32..].fill((64 + row % rows_per_block) as u8);
        change(row, data);
        Ok(())
    }

    #[test]
    fn identifies_both_extents_from_six_row_ends() -> Result<(), String> {
        for (extent, rows_per_block) in [(COMPLETE_BYTES, 64), (PADDED_BYTES, 96)] {
            let mut buffer = [0; BUDGET];
            let mut reads = Vec::new();
            let probe = Probe::read(&mut buffer, extent, |offset, output| {
                reads.push((offset, output.len()));
                read_row_tail(offset, output, rows_per_block, |_, _| {})
            })?;
            let Detection::Structured(format @ Format::HeaderlessRaster(_)) = probe.detection
            else {
                return Err(format!("unrecognized Kodak raster at extent {extent}"));
            };
            let expected_reads = [
                (0, 8),
                (2400, 64),
                (4864, 64),
                (7 * rows_per_block * 2464 + 2400, 64),
                (7 * rows_per_block * 2464 + 4864, 64),
                (14 * rows_per_block * 2464 + 2400, 64),
                (14 * rows_per_block * 2464 + 4864, 64),
            ];
            if reads != expected_reads || probe.scratch.len() != BUDGET - 8 - 384 {
                return Err(format!(
                    "unexpected Kodak reads at extent {extent}: {reads:?}, {} scratch bytes left",
                    probe.scratch.len()
                ));
            }
            let input = Input::new(probe.prefix, extent, probe.scratch, |_, _| {
                Err("Kodak metadata unexpectedly attempted another read")
            });
            let mut fields = Vec::new();
            format.visit_text(input, 128, &mut |kind, bytes| {
                fields.push((kind, bytes.to_vec()));
                Ok(())
            })?;
            if fields
                != [
                    (1, b"image/x-dcraw".to_vec()),
                    (112, b"1216x912".to_vec()),
                    (95, b"Kodak".to_vec()),
                    (96, b"C330".to_vec()),
                ]
            {
                return Err(format!("unexpected Kodak metadata: {fields:?}"));
            }
        }
        Ok(())
    }

    #[test]
    fn declines_other_extents_and_reads_nothing_when_the_probe_cannot_fit() -> Result<(), String> {
        let mut buffer = [0; BUDGET];
        for (extent, limit) in [(COMPLETE_BYTES - 1, BUDGET), (PADDED_BYTES, 8 + 383)] {
            let mut reads = Vec::new();
            let probe = Probe::read(&mut buffer[..limit], extent, |offset, output| {
                reads.push((offset, output.len()));
                read_row_tail(offset, output, 64, |_, _| {})
            })?;
            if !matches!(probe.detection, Detection::Unknown) {
                return Err(format!(
                    "unexpected detection at Kodak extent {extent}, budget {limit}"
                ));
            }
            if !matches!(reads.as_slice(), [(0, 8), (8, requested)] if *requested <= limit - 8) {
                return Err(format!(
                    "unexpected fallback reads with budget {limit}: {reads:?}"
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn declines_uniform_rows_and_trailers_that_stop_repeating() -> Result<(), String> {
        let mut buffer = [0; BUDGET];
        for case in 0..3 {
            let probe = Probe::read(&mut buffer, COMPLETE_BYTES, |offset, output| {
                read_row_tail(offset, output, 64, |row, bytes| match case {
                    0 => bytes[..32].fill(0),
                    1 => bytes[32..].fill(0),
                    2 if row == 14 * 64 => bytes[63] ^= 1,
                    _ => {}
                })
            })?;
            if !matches!(probe.detection, Detection::Unknown) {
                return Err(format!("unexpected Kodak detection in case {case}"));
            }
        }
        Ok(())
    }
}
