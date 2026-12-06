//! Synchronous DNS decoding and transfer to the recursive resolver's owned records.

use super::{
    CoreError, Error, OwnedRecord, Reply, Run, SigningData, canonical, copy_slice, zeroes,
};
use gnunet_dns::{
    AbsoluteTime, Arena, Limits, MAX_COMPRESSION_HOPS, MAX_WIRE_NAME_LENGTH, PacketDecodeError,
    PacketScratch, ParsedPacket, RData, Record, Type,
    dnssec::{canonicalize_rdata, is_canonical_rdata},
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
                limits.arena_bytes,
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
        let (data, signing) = own_rdata(*record, dnssec)?;
        let target = if let RData::Hostname(name) = record.data {
            Some(canonical(name.wire())?)
        } else {
            None
        };
        let expiration = record.expiration.as_micros();
        let ttl = expiration.saturating_sub(now) / 1_000_000;
        // RFC 2181 treats a TTL with its high bit set as zero.
        let expiration = if ttl > i32::MAX as u64 {
            now
        } else {
            expiration
        };
        owned.push(OwnedRecord {
            signing,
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

fn own_rdata(record: Record<'_>, dnssec: bool) -> Result<(Vec<u8>, SigningData), Error> {
    let raw = if let RData::Raw(bytes) = record.data {
        Cow::Borrowed(bytes)
    } else {
        let mut bytes = zeroes(record.data_len()?)?;
        record.data.encode(&mut bytes)?;
        Cow::Owned(bytes)
    };
    if record.kind == Type::TXT {
        let payload = txt(&raw)?;
        // DNSSEC signs the original character strings, including their lengths.
        let signing = if dnssec {
            SigningData::Canonical(own_bytes(raw)?)
        } else {
            SigningData::Unavailable
        };
        return Ok((payload, signing));
    }
    let signing = if !dnssec {
        SigningData::Unavailable
    } else if is_canonical_rdata(record.kind.0, &raw)? {
        SigningData::Payload
    } else {
        let mut canonical = copy_slice(&raw)?;
        canonicalize_rdata(record.kind.0, &mut canonical)?;
        SigningData::Canonical(canonical)
    };
    Ok((own_bytes(raw)?, signing))
}

fn own_bytes(raw: Cow<'_, [u8]>) -> Result<Vec<u8>, Error> {
    match raw {
        Cow::Borrowed(bytes) => copy_slice(bytes),
        Cow::Owned(bytes) => Ok(bytes),
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_dns::Name;

    #[test]
    fn signing_reuses_unchanged_rdata_and_retains_changed_wire_bytes() -> Result<(), Error> {
        let records = [
            Record {
                kind: Type::A,
                data: RData::Raw(b"\xc0\0\x02\x01"),
                ..Record::EMPTY
            },
            Record {
                kind: Type::CNAME,
                data: RData::Hostname(Name::from_wire(b"\x01x\0")?),
                ..Record::EMPTY
            },
            Record {
                kind: Type::CNAME,
                data: RData::Hostname(Name::from_wire(b"\x01X\0")?),
                ..Record::EMPTY
            },
            Record {
                kind: Type::TXT,
                data: RData::Raw(b"\x01a\x01B"),
                ..Record::EMPTY
            },
        ];
        let records = own_records(&records, 0, true)?;
        for record in &records[..2] {
            assert!(matches!(record.signing, SigningData::Payload));
        }
        assert_eq!(records[2].data, b"\x01X\0");
        assert_eq!(records[2].signing_data(), Some(&b"\x01x\0"[..]));
        assert_eq!(records[3].data, b"aB");
        assert_eq!(records[3].signing_data(), Some(&b"\x01a\x01B"[..]));
        Ok(())
    }
}
