//! Read only the observed WAL extent and apply complete, verified transactions.

use super::{
    Catalog, DIGEST, ENTRY, Failure, HEADER, Kind, MAGIC, MAX_BODY, Recovery, Stored, native,
    protocol,
};
use crate::backend::catalog::Mode;
use gnunet_hash::{hash512, hash512_parts};
use gnunet_types::Error;
use std::io::{BufReader, Read};

// Group short reads while leaving large bodies to read mostly into their final buffers.
const READ_AHEAD_BYTES: u64 = 8 * 1024;
const MIN_ENTRY_BYTES: u64 = (ENTRY + DIGEST) as u64;

pub(super) struct Replay {
    pub(super) sequence: u64,
    pub(super) end: u64,
}

// Bulk hydration needs only UID order. The first replacement builds the same
// index as live requests, allowing later replacements to inspect matching peers.
enum Records {
    Loading(Recovery),
    Indexed(Catalog),
}

impl Records {
    fn restore(self, row: Stored) -> Result<Self, Failure> {
        match self {
            Self::Loading(mut recovery) if matches!(row.mode(), Mode::Multiple) => {
                recovery
                    .append(row)
                    .map_err(|error| protocol("wal-record-bound", error))?;
                Ok(Self::Loading(recovery))
            }
            state => {
                let mut catalog = state.into_catalog()?;
                catalog
                    .restore(row)
                    .map_err(|error| protocol("wal-record-bound", error))?;
                Ok(Self::Indexed(catalog))
            }
        }
    }

    fn expire(&mut self, now: u64) {
        match self {
            Self::Loading(recovery) => {
                recovery.expire(now);
            }
            Self::Indexed(catalog) => {
                catalog.remove_expired(now);
            }
        }
    }

    fn into_catalog(self) -> Result<Catalog, Failure> {
        match self {
            Self::Loading(recovery) => recovery
                .finish()
                .map_err(|error| protocol("replay-selector-index", error)),
            Self::Indexed(catalog) => Ok(catalog),
        }
    }
}

struct Entry {
    bytes: [u8; ENTRY],
    sequence: u64,
    length: usize,
    kind: Kind,
}

impl Entry {
    fn read(input: &mut impl Read) -> Result<Self, Failure> {
        let mut bytes = [0; ENTRY];
        input
            .read_exact(&mut bytes)
            .map_err(|e| native("replay-entry", e))?;
        let malformed = || protocol("wal-entry", Error::Storage);
        let length = u32::from_be_bytes(bytes[..4].try_into().map_err(|_| malformed())?) as usize;
        let sequence = u64::from_be_bytes(bytes[4..12].try_into().map_err(|_| malformed())?);
        let kind =
            Kind::decode(bytes[12]).ok_or_else(|| protocol("wal-entry-shape", Error::Storage))?;
        if length > MAX_BODY || bytes[13..] != [0, 0, 0] || sequence == 0 {
            return Err(protocol("wal-entry-shape", Error::Storage));
        }
        Ok(Self {
            bytes,
            sequence,
            length,
            kind,
        })
    }

    fn total_bytes(&self) -> u64 {
        MIN_ENTRY_BYTES + self.length as u64
    }

    fn read_payload(&self, input: &mut impl Read, body: &mut [u8]) -> Result<(), Failure> {
        input
            .read_exact(body)
            .map_err(|e| native("replay-body", e))?;
        let mut sum = [0; DIGEST];
        input
            .read_exact(&mut sum)
            .map_err(|e| native("replay-digest", e))?;
        if hash512_parts(&[&self.bytes, body]) != sum {
            return Err(protocol("wal-checksum", Error::Storage));
        }
        Ok(())
    }

    fn record(&self, input: &mut impl Read) -> Result<Vec<u8>, Failure> {
        let mut body = Vec::new();
        body.try_reserve_exact(self.length)
            .map_err(|_| protocol("replay-allocation", Error::Capacity))?;
        body.resize(self.length, 0);
        self.read_payload(input, &mut body)?;
        Ok(body)
    }

    fn expiry(&self, input: &mut impl Read) -> Result<u64, Failure> {
        let mut cutoff = [0; size_of::<u64>()];
        if cutoff.len() != self.length {
            return Err(protocol("wal-expiry", Error::Storage));
        }
        self.read_payload(input, &mut cutoff)?;
        Ok(u64::from_be_bytes(cutoff))
    }
}

pub(super) fn read(
    input: &mut impl Read,
    recovery: Recovery,
    size: u64,
) -> Result<(Replay, Catalog), Failure> {
    let mut input = input.take(size);
    let mut header = [0; HEADER];
    input
        .read_exact(&mut header)
        .map_err(|e| native("replay-header", e))?;
    if &header[..8] != MAGIC || hash512(&header[..16]) != header[16..] {
        return Err(protocol("wal-header", Error::Storage));
    }
    let checkpoint = u64::from_be_bytes(
        header[8..16]
            .try_into()
            .map_err(|_| protocol("wal-header", Error::Storage))?,
    );
    let mut replay = Replay {
        sequence: checkpoint,
        end: HEADER as u64,
    };
    let mut records = Records::Loading(recovery);
    let remaining = size - replay.end;
    if remaining < MIN_ENTRY_BYTES {
        return Ok((replay, records.into_catalog()?));
    }

    let mut input = BufReader::with_capacity(remaining.min(READ_AHEAD_BYTES) as usize, input);
    let mut last_snapshot = Some(0);
    while size - replay.end >= MIN_ENTRY_BYTES {
        let entry = Entry::read(&mut input)?;
        if size - replay.end < entry.total_bytes() {
            break;
        }
        let sequence = entry.sequence;
        match entry.kind {
            Kind::Snapshot => {
                let body = entry.record(&mut input)?;
                let (Records::Loading(recovery), Some(prior)) = (&mut records, last_snapshot)
                else {
                    return Err(protocol("snapshot-sequence", Error::Replay));
                };
                if sequence <= prior || sequence > checkpoint {
                    return Err(protocol("snapshot-sequence", Error::Replay));
                }
                let row =
                    Stored::load(sequence, body).map_err(|e| protocol("snapshot-record", e))?;
                recovery
                    .append(row)
                    .map_err(|e| protocol("snapshot-bound", e))?;
                last_snapshot = Some(sequence);
            }
            Kind::Store => {
                let body = entry.record(&mut input)?;
                advance(&mut replay, &mut last_snapshot, sequence)?;
                let row = Stored::load(sequence, body).map_err(|e| protocol("wal-record", e))?;
                records = records.restore(row)?;
            }
            Kind::Expire => {
                let now = entry.expiry(&mut input)?;
                advance(&mut replay, &mut last_snapshot, sequence)?;
                records.expire(now);
            }
        }
        replay.end += entry.total_bytes();
    }
    let catalog = match records {
        Records::Indexed(mut catalog) => {
            catalog.reclaim_capacity();
            catalog
        }
        loading => loading.into_catalog()?,
    };
    Ok((replay, catalog))
}

fn advance(
    replay: &mut Replay,
    last_snapshot: &mut Option<u64>,
    sequence: u64,
) -> Result<(), Failure> {
    if replay.sequence.checked_add(1) != Some(sequence) {
        return Err(protocol("wal-sequence", Error::Replay));
    }
    replay.sequence = sequence;
    *last_snapshot = None;
    Ok(())
}
