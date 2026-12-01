//! Synchronous DNS decoding and transfer to the recursive resolver's owned records.

use super::{CoreError, Error, OwnedRecord, Reply, Run, canonical, copy_slice, zeroes};
use gnunet_dns::{
    AbsoluteTime, Arena, Limits, MAX_COMPRESSION_HOPS, MAX_WIRE_NAME_LENGTH, PacketDecodeError,
    PacketScratch, ParsedPacket, RData, Record, Type,
};
use std::borrow::Cow;

const INLINE_ARENA_BYTES: usize = 4 * MAX_WIRE_NAME_LENGTH;

impl Run {
    pub(super) fn parse(&self, input: &[u8], now: u64, dnssec: bool) -> Result<Reply, Error> {
        let limits = self.shared.limits;
        let wire_limits = Limits {
            maximum_packet_bytes: limits.bytes,
            maximum_queries: 1,
            maximum_records: limits.records,
            maximum_compression_hops: MAX_COMPRESSION_HOPS,
            maximum_work: limits
                .arena_bytes
                .checked_mul(16)
                .ok_or(CoreError::Overflow)?,
            maximum_text_input_bytes: MAX_WIRE_NAME_LENGTH,
        };
        let mut inline = [0; INLINE_ARENA_BYTES];
        let mut overflow = Vec::new();
        let mut extent = inline.len().min(limits.arena_bytes);
        loop {
            self.native(self.bounds.hard())?;
            let storage = if extent <= inline.len() {
                &mut inline[..extent]
            } else {
                overflow
                    .try_reserve_exact(extent - overflow.len())
                    .map_err(Error::allocation)?;
                overflow.resize(extent, 0);
                overflow.as_mut_slice()
            };
            let mut arena = Arena::new(storage);
            let result = PacketScratch::with_borrowed_edns_in(
                input,
                AbsoluteTime::from_micros(now),
                &mut arena,
                wire_limits,
                |decoded| self.own_reply(decoded, input.len(), now, dnssec),
            );
            match result {
                Ok(reply) => return reply,
                Err(PacketDecodeError::Protocol(CoreError::Capacity))
                    if arena.capacity_exceeded() && extent < limits.arena_bytes =>
                {
                    extent = extent.saturating_mul(2).min(limits.arena_bytes);
                }
                Err(PacketDecodeError::Protocol(error)) => return Err(error.into()),
                Err(PacketDecodeError::Allocation(error)) => return Err(Error::allocation(error)),
            }
        }
    }

    fn own_reply(
        &self,
        decoded: ParsedPacket<'_, '_>,
        wire_len: usize,
        now: u64,
        dnssec: bool,
    ) -> Result<Reply, Error> {
        let packet = decoded.packet();
        if packet.queries.len() != 1 {
            return Err(CoreError::Capacity.into());
        }
        if packet.consumed != wire_len {
            return Err(CoreError::Malformed.into());
        }
        let code = decoded.response_code()?;
        {
            let mut trace = self.state.trace.borrow_mut();
            trace.last_response_code = Some(code);
            trace.last_flags = Some(packet.flags);
        }
        Ok(Reply {
            at: now,
            code,
            answers: own_records(packet.answers, now, dnssec)?,
            authority: own_records(packet.authority, now, dnssec)?,
            additional: own_records(packet.additional, now, dnssec)?,
        })
    }
}

fn own_records(records: &[Record<'_>], now: u64, dnssec: bool) -> Result<Vec<OwnedRecord>, Error> {
    let records = records.iter().filter(|record| record.kind != Type::OPT);
    let mut owned = Vec::new();
    owned
        .try_reserve_exact(records.clone().count())
        .map_err(Error::allocation)?;
    for record in records {
        let raw = if let RData::Raw(bytes) = record.data {
            Cow::Borrowed(bytes)
        } else {
            let mut bytes = zeroes(record.data_len()?)?;
            record.data.encode(&mut bytes)?;
            Cow::Owned(bytes)
        };
        let signed = if dnssec {
            let mut canonical = zeroes(raw.len())?;
            gnunet_dns::dnssec::canonical_rdata(record.kind.0, &raw, &mut canonical)?;
            Some(canonical)
        } else {
            None
        };
        let data = if record.kind == Type::TXT {
            txt(&raw)?
        } else {
            match raw {
                Cow::Borrowed(bytes) => copy_slice(bytes)?,
                Cow::Owned(bytes) => bytes,
            }
        };
        let target = if let RData::Hostname(name) = record.data {
            Some(canonical(name.wire())?)
        } else {
            None
        };
        let expiration = record.expiration.as_micros();
        let ttl = expiration.saturating_sub(now) / 1_000_000;
        // RFC 2181 treats a TTL with its high bit set as zero.
        let (expiration, ttl) = if ttl > i32::MAX as u64 {
            (now, 0)
        } else {
            (
                expiration,
                u32::try_from(ttl).map_err(|_| CoreError::Overflow)?,
            )
        };
        owned.push(OwnedRecord {
            signed,
            ttl,
            name: canonical(record.name.wire())?,
            kind: record.kind.0,
            class: record.class,
            expiration,
            data,
            target,
        });
    }
    Ok(owned)
}

fn txt(input: &[u8]) -> Result<Vec<u8>, Error> {
    if input.is_empty() {
        return Err(CoreError::Malformed.into());
    }
    let mut output = Vec::new();
    output
        .try_reserve_exact(input.len())
        .map_err(Error::allocation)?;
    let mut remaining = input;
    while let Some((&len, bytes)) = remaining.split_first() {
        let (text, rest) = bytes
            .split_at_checked(usize::from(len))
            .ok_or(CoreError::Truncated)?;
        output.extend_from_slice(text);
        remaining = rest;
    }
    Ok(output)
}
