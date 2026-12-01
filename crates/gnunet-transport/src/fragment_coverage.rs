//! Shared coverage for bounded and heap backed fragment reassembly.

use gnunet_types::Error;

const WIDTH: usize = u8::BITS as usize;

pub(crate) const fn bitmap_len(body_len: usize) -> usize {
    body_len.div_ceil(WIDTH)
}

/// Nonempty fragment bytes and their validated extent within an original.
pub(crate) struct Span<'a> {
    start: usize,
    end: usize,
    bytes: &'a [u8],
}

impl<'a> Span<'a> {
    pub(crate) fn new(start: usize, total: usize, bytes: &'a [u8]) -> Result<Self, Error> {
        let end = start.checked_add(bytes.len()).ok_or(Error::Overflow)?;
        if bytes.is_empty() || end > total {
            return Err(Error::Malformed);
        }
        Ok(Self { start, end, bytes })
    }

    /// Accept the span and return how many bytes it newly covers.
    /// Both buffers remain unchanged if any covered byte disagrees.
    pub(crate) fn insert(self, body: &mut [u8], coverage: &mut [u8]) -> Result<usize, Error> {
        let Self { start, end, bytes } = self;
        let target = body.get_mut(start..end).ok_or(Error::Capacity)?;
        let (first, rest) = coverage
            .get_mut(start / WIDTH..bitmap_len(end))
            .and_then(<[_]>::split_first_mut)
            .ok_or(Error::Capacity)?;
        let shift = start % WIDTH;
        let leading = bytes.len().min(WIDTH - shift);
        let first_mask = low_bits(leading) << shift;
        let first_seen = *first & first_mask;

        let Some((last, middle)) = rest.split_last_mut() else {
            let overlap = check_overlap(target, bytes, first_seen >> shift)?;
            if overlap < bytes.len() {
                target.copy_from_slice(bytes);
                *first |= first_mask;
            }
            return Ok(bytes.len() - overlap);
        };
        let last_mask = low_bits((end - 1) % WIDTH + 1);
        let last_seen = *last & last_mask;

        // A duplicate needs one contiguous comparison and no writes.
        if first_seen == first_mask
            && last_seen == last_mask
            && middle.iter().all(|&seen| seen == u8::MAX)
        {
            return if target == bytes {
                Ok(0)
            } else {
                Err(Error::Malformed)
            };
        }

        let overlap = if (first_seen | last_seen) == 0 && middle.iter().all(|&seen| seen == 0) {
            0
        } else {
            let (target_head, target_rest) = target.split_at(leading);
            let (input_head, input_rest) = bytes.split_at(leading);
            // Keep the last block separate even when it is exactly WIDTH bytes.
            let middle_len = middle.len() * WIDTH;
            let (target_middle, target_tail) = target_rest.split_at(middle_len);
            let (input_middle, input_tail) = input_rest.split_at(middle_len);
            let mut overlap = check_overlap(target_head, input_head, first_seen >> shift)?;
            let (target_blocks, _) = target_middle.as_chunks::<WIDTH>();
            let (input_blocks, _) = input_middle.as_chunks::<WIDTH>();
            for ((&seen, stored), incoming) in middle.iter().zip(target_blocks).zip(input_blocks) {
                if seen == u8::MAX {
                    if stored != incoming {
                        return Err(Error::Malformed);
                    }
                    overlap += WIDTH;
                } else if seen != 0 {
                    overlap += check_overlap(stored, incoming, seen)?;
                }
            }
            overlap + check_overlap(target_tail, input_tail, last_seen)?
        };

        // The covered bytes already match, so a single copy can fill every gap.
        target.copy_from_slice(bytes);
        *first |= first_mask;
        middle.fill(u8::MAX);
        *last |= last_mask;
        Ok(bytes.len() - overlap)
    }
}

fn low_bits(count: usize) -> u8 {
    u8::MAX >> (WIDTH - count)
}

// The low bit corresponds to the first byte of each slice.
fn check_overlap(stored: &[u8], incoming: &[u8], mut seen: u8) -> Result<usize, Error> {
    if seen == 0 {
        return Ok(0);
    }
    let count = seen.count_ones() as usize;
    if count == incoming.len() {
        return if stored == incoming {
            Ok(count)
        } else {
            Err(Error::Malformed)
        };
    }
    while seen != 0 {
        let index = seen.trailing_zeros() as usize;
        if stored[index] != incoming[index] {
            return Err(Error::Malformed);
        }
        seen &= seen - 1;
    }
    Ok(count)
}
