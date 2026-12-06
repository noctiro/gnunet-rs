//! Original payload coverage, shared by remote ACKs and local transfer results.
use alloc::vec::Vec;
use gnunet_types::Error;

const BITS: usize = u8::BITS as usize;
const WORD_BYTES: usize = core::mem::size_of::<usize>();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Span {
    pub(crate) start: usize,
    pub(crate) end: usize,
}

impl Span {
    pub(crate) fn len(self) -> usize {
        self.end - self.start
    }
}

/// A settled prefix, with one bit per byte only when settlement can leave gaps.
pub(crate) struct Coverage {
    bits: Option<Vec<u8>>,
    length: usize,
    settled: usize,
}

impl Coverage {
    pub(crate) const fn bitmap_bytes(length: usize) -> usize {
        length.div_ceil(BITS)
    }

    pub(crate) fn new(length: usize, prefix: usize) -> Result<Self, Error> {
        if prefix > length {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            bits: None,
            length,
            settled: prefix,
        })
    }

    /// Prepare a replacement before committing a span that might settle ahead
    /// of the current prefix. Any prior compact spans start within the prefix.
    pub(crate) fn prepare_span(&self, span: Span) -> Result<Option<Self>, Error> {
        if span.start > span.end || span.end > self.length {
            return Err(Error::InvalidInput);
        }
        if self.bits.is_some() || span.start == span.end || span.start <= self.settled {
            return Ok(None);
        }

        let bytes = Self::bitmap_bytes(self.length);
        let mut bits = Vec::new();
        bits.try_reserve_exact(bytes).map_err(|_| Error::Capacity)?;
        bits.resize(self.settled / BITS, u8::MAX);
        let tail = self.settled % BITS;
        if tail != 0 {
            bits.push(u8::MAX >> (BITS - tail));
        }
        bits.resize(bytes, 0);
        Ok(Some(Self {
            bits: Some(bits),
            length: self.length,
            settled: self.settled,
        }))
    }

    pub(crate) fn charge(&self) -> usize {
        self.bits.as_ref().map_or(0, Vec::len)
    }

    pub(crate) fn complete(&self) -> bool {
        self.settled == self.length
    }

    pub(crate) const fn covered_bytes(&self) -> usize {
        self.settled
    }

    pub(crate) const fn total_bytes(&self) -> usize {
        self.length
    }

    /// Settle a published span after committing its prepared upgrade, if any.
    pub(crate) fn mark(&mut self, span: Span) {
        debug_assert!(span.start <= span.end && span.end <= self.length);
        if span.start == span.end || self.complete() {
            return;
        }
        if span.start == 0 && span.end == self.length {
            self.settled = self.length;
            self.bits = None;
            return;
        }
        let Some(bits) = self.bits.as_mut() else {
            debug_assert!(span.start <= self.settled, "stage gaps before sending");
            if span.start <= self.settled {
                self.settled = self.settled.max(span.end);
            }
            return;
        };

        let last = span.end - 1;
        let (first_byte, last_byte) = (span.start / BITS, last / BITS);
        let first_mask = u8::MAX << (span.start % BITS);
        let last_mask = u8::MAX >> (BITS - 1 - last % BITS);
        if first_byte == last_byte {
            self.settled += mark_byte(&mut bits[first_byte], first_mask & last_mask);
        } else {
            self.settled += mark_byte(&mut bits[first_byte], first_mask);
            self.settled += mark_full_bytes(&mut bits[first_byte + 1..last_byte]);
            self.settled += mark_byte(&mut bits[last_byte], last_mask);
        }
        if self.complete() {
            self.bits = None;
        }
    }

    pub(crate) fn gap(&self, span: Span) -> Option<Span> {
        debug_assert!(span.start <= span.end && span.end <= self.length);
        if span.start == span.end || self.complete() {
            return None;
        }
        if self.settled == 0 {
            return Some(span);
        }
        let Some(bits) = self.bits.as_deref() else {
            let start = span.start.max(self.settled);
            return (start < span.end).then_some(Span {
                start,
                end: span.end,
            });
        };
        let start = first_bit(bits, span, u8::MAX)?;
        let end = first_bit(
            bits,
            Span {
                start: start + 1,
                end: span.end,
            },
            0,
        )
        .unwrap_or(span.end);
        Some(Span { start, end })
    }
}

fn mark_byte(byte: &mut u8, mask: u8) -> usize {
    let added = (mask & !*byte).count_ones() as usize;
    *byte |= mask;
    added
}

fn mark_full_bytes(bytes: &mut [u8]) -> usize {
    let (words, tail) = bytes.as_chunks_mut::<WORD_BYTES>();
    let mut added = 0;
    for word in words {
        added += usize::from_ne_bytes(*word).count_zeros() as usize;
        *word = usize::MAX.to_ne_bytes();
    }
    for byte in tail {
        added += mark_byte(byte, u8::MAX);
    }
    added
}

// XOR with all ones to find a clear bit, or zero to find a set bit.
fn first_bit(bits: &[u8], span: Span, invert: u8) -> Option<usize> {
    if span.start == span.end {
        return None;
    }
    let lo = span.start / BITS;
    let hi = span.end.div_ceil(BITS);
    let first = (bits[lo] ^ invert) & (u8::MAX << (span.start % BITS));
    let bit = if first != 0 {
        first.trailing_zeros() as usize
    } else {
        BITS + first_matching_bit(&bits[lo + 1..hi], invert)?
    };
    let offset = lo * BITS + bit;
    (offset < span.end).then_some(offset)
}

fn first_matching_bit(bits: &[u8], invert: u8) -> Option<usize> {
    let (words, tail) = bits.as_chunks::<WORD_BYTES>();
    let mask = usize::from_le_bytes([invert; WORD_BYTES]);
    for (index, word) in words.iter().enumerate() {
        let matches = usize::from_le_bytes(*word) ^ mask;
        if matches != 0 {
            return Some(index * (WORD_BYTES * BITS) + matches.trailing_zeros() as usize);
        }
    }
    let rest = bits.len() - tail.len();
    tail.iter().enumerate().find_map(|(index, &byte)| {
        let matches = byte ^ invert;
        (matches != 0).then(|| (rest + index) * BITS + matches.trailing_zeros() as usize)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_marks_keep_exact_gaps_at_partial_byte_boundaries() -> Result<(), Error> {
        let s = |start, end| Span { start, end };
        let mut coverage = Coverage::new(29, 3)?;
        if coverage.prepare_span(s(0, 5))?.is_some() || coverage.charge() != 0 {
            return Err(Error::Conflict);
        }
        coverage = coverage.prepare_span(s(6, 21))?.ok_or(Error::Conflict)?;
        coverage.mark(s(6, 21));
        coverage.mark(s(5, 10));
        coverage.mark(s(24, 29));
        if coverage.covered_bytes() != 24
            || coverage.gap(s(1, 29)) != Some(s(3, 5))
            || coverage.gap(s(6, 20)).is_some()
            || coverage.gap(s(19, 23)) != Some(s(21, 23))
            || coverage.gap(s(7, 29)) != Some(s(21, 24))
        {
            return Err(Error::Conflict);
        }
        coverage.mark(s(3, 5));
        coverage.mark(s(21, 24));
        coverage.mark(s(28, 29));
        if coverage.complete()
            && coverage.covered_bytes() == 29
            && coverage.charge() == 0
            && coverage.gap(s(0, 29)).is_none()
        {
            Ok(())
        } else {
            Err(Error::Conflict)
        }
    }
}
