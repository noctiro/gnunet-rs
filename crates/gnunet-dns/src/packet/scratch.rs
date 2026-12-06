//! Reusable storage for hosts that parse complete wire datagrams.

use super::{
    MAX_EXPANDED_NAMES_PER_RECORD, Packet, PacketInput, ParsedPacket, Query,
    storage::{Borrowed, ExpansionBudget},
};
use crate::{AbsoluteTime, Arena, Error, Limits, MAX_WIRE_NAME_LENGTH, Record, edns::Observation};
use alloc::{collections::TryReserveError, vec::Vec};
use core::fmt;

const INLINE_QUERIES: usize = 1;
const INLINE_RECORDS: usize = 8;
const INLINE_EXPANSION_BYTES: usize = 4 * MAX_WIRE_NAME_LENGTH;

/// Failure while preparing or decoding a packet with allocated object slots.
#[derive(Debug)]
pub enum PacketDecodeError {
    /// The packet violated its wire, work, or arena bounds.
    Protocol(Error),
    /// Allocation of the counted object slots failed.
    Allocation(TryReserveError),
}

impl fmt::Display for PacketDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(error) => error.fmt(formatter),
            Self::Allocation(error) => error.fmt(formatter),
        }
    }
}

impl core::error::Error for PacketDecodeError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Protocol(error) => Some(error),
            Self::Allocation(error) => Some(error),
        }
    }
}

/// A bounded packet workspace for callers with an allocator.
///
/// Views borrow wire data. Expanded fields use stack storage first, then an
/// arena retained up to the wire packet limit. Larger expansions use temporary
/// storage. The expanded size limit counts all decoded fields, including
/// borrowed ones. Object slots beyond the inline capacity allocate from their
/// validated counts.
pub struct PacketScratch {
    resident: Vec<u8>,
    limits: Limits,
    expanded_limit: usize,
}

impl fmt::Debug for PacketScratch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PacketScratch")
            .field("resident_bytes", &self.resident.len())
            .field("limits", &self.limits)
            .field("expanded_limit", &self.expanded_limit)
            .finish()
    }
}

impl PacketScratch {
    /// Set the wire, work and expanded size limits without allocating.
    pub fn new(limits: Limits, expanded_limit: usize) -> Result<Self, Error> {
        if expanded_limit > isize::MAX as usize {
            return Err(Error::Capacity);
        }
        Ok(Self {
            resident: Vec::new(),
            limits,
            expanded_limit,
        })
    }

    /// Lend a borrowed packet and its EDNS fields using the caller's arena.
    /// Only object slots above the inline capacity allocate. The expanded
    /// limit counts decompressed names and reconstructed fields, including
    /// compressed names that still borrow from the input. Only fields that
    /// need assembly occupy the arena. To retry arena exhaustion, provide a
    /// larger arena with the same expanded limit.
    pub fn with_borrowed_edns_in<'a, T>(
        input: &'a [u8],
        now: AbsoluteTime,
        arena: &mut Arena<'a>,
        limits: Limits,
        expanded_limit: usize,
        consume: impl FnOnce(ParsedPacket<'_, '_>) -> T,
    ) -> Result<T, PacketDecodeError> {
        let input = PacketInput::admit(input, limits).map_err(PacketDecodeError::Protocol)?;
        input
            .with_slots(|queries, records| {
                let mut edns = Observation::Absent;
                let mut storage = ExpansionBudget::expanded_fields(Borrowed(arena), expanded_limit);
                let packet = input
                    .parse(now, &mut storage, queries, records, Some(&mut edns))
                    .map_err(PacketDecodeError::Protocol)?;
                Ok(consume(ParsedPacket { packet, edns }))
            })
            .map_err(PacketDecodeError::Allocation)?
    }

    /// Decode one packet and lend it to the callback only on success.
    ///
    /// Impossible section counts are rejected before allocating. Only physical
    /// arena exhaustion grows the workspace; wire, work and expanded size
    /// errors do not. Absolute record expiry always uses the original `now`.
    pub fn with_packet<T>(
        &mut self,
        input: &[u8],
        now: AbsoluteTime,
        consume: impl FnOnce(Packet<'_, '_>) -> T,
    ) -> Result<T, Error> {
        let packet = PacketInput::admit(input, self.limits)?;

        let mut inline = [0; INLINE_EXPANSION_BYTES];
        let mut extent = self
            .resident
            .len()
            .max(inline.len().min(self.expanded_limit));
        let retain_limit = self.limits.maximum_packet_bytes.min(self.expanded_limit);
        let mut consume = consume;
        loop {
            let bytes = if extent <= inline.len() {
                &mut inline[..extent]
            } else {
                grow(&mut self.resident, extent)?;
                self.resident.as_mut_slice()
            };
            match packet.attempt(now, bytes, self.expanded_limit, consume) {
                Ok(result) => return Ok(result),
                Err(Attempt::Fault(error)) => return Err(error),
                Err(Attempt::Arena(retry)) => consume = retry,
            }
            let maximum = packet.expansion_bound()?.min(self.expanded_limit);
            if extent >= maximum {
                return Err(Error::Capacity);
            }
            if extent >= retain_limit {
                let mut temporary = Vec::new();
                grow(&mut temporary, maximum)?;
                return packet
                    .attempt(now, &mut temporary, self.expanded_limit, consume)
                    .map_err(Attempt::error);
            }
            extent = extent.saturating_mul(2).min(retain_limit).min(maximum);
        }
    }
}

fn grow(bytes: &mut Vec<u8>, len: usize) -> Result<(), Error> {
    bytes
        .try_reserve_exact(len - bytes.len())
        .map_err(|_| Error::Capacity)?;
    bytes.resize(len, 0);
    Ok(())
}

impl<'i> PacketInput<'i> {
    fn expansion_bound(&self) -> Result<usize, Error> {
        self.sections
            .records
            .checked_mul(MAX_EXPANDED_NAMES_PER_RECORD)
            .and_then(|n| n.checked_add(self.sections.queries))
            .and_then(|n| n.checked_mul(MAX_WIRE_NAME_LENGTH))
            .ok_or(Error::Overflow)
    }

    fn attempt<T, F: FnOnce(Packet<'_, '_>) -> T>(
        &self,
        now: AbsoluteTime,
        bytes: &mut [u8],
        expanded_limit: usize,
        consume: F,
    ) -> Result<T, Attempt<F>> {
        self.with_slots(|queries, records| {
            let mut arena = Arena::new(bytes);
            let mut storage = ExpansionBudget::all_fields(Borrowed(&mut arena), expanded_limit);
            match self.parse(now, &mut storage, queries, records, None) {
                Ok(packet) => Ok(consume(packet)),
                Err(Error::Capacity) if arena.capacity_exceeded() => Err(Attempt::Arena(consume)),
                Err(error) => Err(Attempt::Fault(error)),
            }
        })
        .map_err(|_| Attempt::Fault(Error::Capacity))?
    }

    fn with_slots<'a, T>(
        &self,
        consume: impl FnOnce(&mut [Query<'a>], &mut [Record<'a>]) -> T,
    ) -> Result<T, TryReserveError> {
        let mut inline_queries = [Query::EMPTY; INLINE_QUERIES];
        let mut inline_records = [Record::EMPTY; INLINE_RECORDS];
        let mut queries = Slots::new(&mut inline_queries, self.sections.queries, Query::EMPTY)?;
        let mut records = Slots::new(&mut inline_records, self.sections.records, Record::EMPTY)?;
        Ok(consume(queries.as_mut(), records.as_mut()))
    }
}

enum Attempt<F> {
    Arena(F),
    Fault(Error),
}

impl<F> Attempt<F> {
    fn error(self) -> Error {
        match self {
            Self::Arena(_) => Error::Capacity,
            Self::Fault(error) => error,
        }
    }
}

enum Slots<'a, T> {
    Inline(&'a mut [T]),
    Heap(Vec<T>),
}

impl<'a, T: Copy> Slots<'a, T> {
    fn new(inline: &'a mut [T], needed: usize, empty: T) -> Result<Self, TryReserveError> {
        if needed <= inline.len() {
            return Ok(Self::Inline(&mut inline[..needed]));
        }
        let mut heap = Vec::new();
        heap.try_reserve_exact(needed)?;
        heap.resize(needed, empty);
        Ok(Self::Heap(heap))
    }

    fn as_mut(&mut self) -> &mut [T] {
        match self {
            Self::Inline(slots) => slots,
            Self::Heap(slots) => slots,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HEADER_LEN;

    #[test]
    fn ordinary_response_borrows_payload_without_retaining_an_arena() -> Result<(), Error> {
        let wire = b"\x12\x34\x81\x80\0\x01\0\x01\0\0\0\0\x01x\0\0\x01\0\x01\xc0\x0c\0\x01\0\x01\0\0\0\x1e\0\x04\xc0\0\x02\x01";
        let expanded = 2 * b"\x01x\0".len() + 4;
        let mut scratch = PacketScratch::new(Limits::DNS, expanded)?;
        scratch.with_packet(wire, AbsoluteTime::UNIX_EPOCH, |packet| {
            let answer = packet.answers[0];
            assert!(core::ptr::eq(answer.name.wire(), packet.queries[0].name.wire()));
            assert!(matches!(answer.data, crate::RData::Raw(data) if core::ptr::eq(data, &wire[wire.len() - 4..])));
        })?;
        assert!(scratch.resident.is_empty());
        let mut scratch = PacketScratch::new(Limits::DNS, expanded - 1)?;
        assert_eq!(
            scratch.with_packet(wire, AbsoluteTime::UNIX_EPOCH, |_| ()),
            Err(Error::Capacity),
        );
        Ok(())
    }

    #[test]
    fn compressed_expansion_uses_temporary_storage_with_the_original_byte_limit()
    -> Result<(), Error> {
        let mut name = Vec::new();
        for (n, byte) in [(63u8, b'a'), (63, b'b'), (63, b'c'), (61, b'd')] {
            name.push(n);
            name.resize(name.len() + usize::from(n), byte);
        }
        name.push(0);
        assert_eq!(name.len(), MAX_WIRE_NAME_LENGTH);

        const ANSWERS: u8 = 10;
        let mut wire = Vec::from([0, 7, 0x81, 0x80, 0, 1, 0, ANSWERS, 0, 0, 0, 0]);
        wire.extend_from_slice(&name);
        wire.extend_from_slice(&[0, 14, 0, 1]);
        for _ in 0..ANSWERS {
            // Owner and both MINFO names point to the maximal question name.
            wire.extend_from_slice(&[0xc0, 12, 0, 14, 0, 1, 0, 0, 0, 17, 0, 4, 0xc0, 12, 0xc0, 12]);
        }
        let limits = Limits {
            maximum_packet_bytes: 512,
            maximum_queries: 1,
            maximum_records: usize::from(ANSWERS),
            ..Limits::DNS
        };
        let now = AbsoluteTime::from_micros(5);
        // The MINFO representation stores both names as one raw byte slice.
        let expanded = (1 + 5 * usize::from(ANSWERS)) * name.len();
        let mut scratch = PacketScratch::new(limits, expanded)?;
        assert!(scratch.resident.is_empty());
        scratch.with_packet(&wire, now, |packet| {
            assert_eq!(packet.consumed, wire.len());
            assert_eq!(packet.queries[0].name.wire(), name);
            assert_eq!(packet.answers.len(), usize::from(ANSWERS));
            for answer in packet.answers {
                assert_eq!(answer.name.wire(), name);
                assert_eq!(answer.expiration.as_micros(), 17_000_005);
                assert!(matches!(
                    answer.data,
                    crate::RData::Raw(data) if data.len() == 2 * name.len()
                        && data[..name.len()] == name && data[name.len()..] == name
                ));
            }
        })?;
        assert!(scratch.resident.is_empty());

        let mut too_small = PacketScratch::new(limits, expanded - 1)?;
        let mut called = false;
        assert_eq!(
            too_small.with_packet(&wire, now, |_| called = true),
            Err(Error::Capacity)
        );
        assert!(!called);
        assert_eq!(
            too_small.with_packet(&[0; HEADER_LEN], now, |packet| packet.consumed)?,
            HEADER_LEN
        );
        Ok(())
    }

    #[test]
    fn impossible_wire_counts_and_header_work_refuse_before_allocating() -> Result<(), Error> {
        let mut scratch = PacketScratch::new(
            Limits {
                maximum_queries: 1,
                ..Limits::DNS
            },
            32_768,
        )?;
        let mut wire = [0; HEADER_LEN + 10];
        wire[4..6].copy_from_slice(&2u16.to_be_bytes());
        assert_eq!(
            scratch.with_packet(&wire[..HEADER_LEN], AbsoluteTime::UNIX_EPOCH, |_| ()),
            Err(Error::Truncated)
        );
        assert_eq!(
            scratch.with_packet(&wire, AbsoluteTime::UNIX_EPOCH, |_| ()),
            Err(Error::Capacity)
        );
        assert!(scratch.resident.is_empty());

        let mut scratch = PacketScratch::new(
            Limits {
                maximum_work: HEADER_LEN - 1,
                ..Limits::DNS
            },
            32_768,
        )?;
        assert_eq!(
            scratch.with_packet(&[0; HEADER_LEN], AbsoluteTime::UNIX_EPOCH, |_| ()),
            Err(Error::Capacity)
        );
        assert!(scratch.resident.is_empty());
        Ok(())
    }
}
