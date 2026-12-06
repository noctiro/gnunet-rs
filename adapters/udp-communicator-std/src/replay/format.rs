//! Exact existing identity-bound replay image and checked record bounds.
use super::{JournalError, PeerId};
use gnunet_types::Error;

const HEADER: usize = 48;
const RECORD_BYTES: usize = 40;
const CHECKSUM: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Record {
    peer: PeerId,
    monotonic: u64,
}

#[derive(Debug, Default, Eq, PartialEq)]
pub(super) struct Snapshot {
    highwater: u64,
    records: Vec<Record>,
}

impl Snapshot {
    fn peer_index(&self, peer: PeerId) -> Result<usize, usize> {
        self.records
            .binary_search_by_key(&peer, |record| record.peer)
    }

    pub(super) fn latest(&self, peer: PeerId) -> Option<u64> {
        self.peer_index(peer)
            .ok()
            .map(|at| self.records[at].monotonic)
    }

    pub(super) fn advance_peer(
        &self,
        peer: PeerId,
        monotonic: u64,
        maximum: usize,
    ) -> Result<Self, JournalError> {
        let (before, after) = match self.peer_index(peer) {
            Ok(at) if monotonic <= self.records[at].monotonic => return Err(Error::Replay.into()),
            Err(_) if self.records.len() >= maximum => return Err(Error::Capacity.into()),
            Ok(at) => (&self.records[..at], &self.records[at + 1..]),
            Err(at) => self.records.split_at(at),
        };
        let count = (before.len() + after.len())
            .checked_add(1)
            .ok_or(Error::Overflow)?;
        let mut records = reserve_records(count)?;
        records.extend_from_slice(before);
        records.push(Record { peer, monotonic });
        records.extend_from_slice(after);
        Ok(Self {
            highwater: self.highwater,
            records,
        })
    }

    pub(super) fn reserve_monotime(
        &self,
        minimum: u64,
        span: u64,
    ) -> Result<(Self, (u64, u64)), JournalError> {
        let tail = span.checked_sub(1).ok_or(Error::InvalidInput)?;
        let first = minimum.max(self.highwater.checked_add(1).ok_or(Error::Overflow)?);
        let end = first.checked_add(tail).ok_or(Error::Overflow)?;
        let mut records = reserve_records(self.records.len())?;
        records.extend_from_slice(&self.records);
        Ok((
            Self {
                highwater: end,
                records,
            },
            (first, end),
        ))
    }

    pub(super) fn encoded_len_for(count: usize) -> Result<usize, Error> {
        HEADER
            .checked_add(count.checked_mul(RECORD_BYTES).ok_or(Error::Overflow)?)
            .and_then(|n| n.checked_add(CHECKSUM))
            .ok_or(Error::Overflow)
    }

    pub(super) fn encode(&self, local: PeerId) -> Result<Vec<u8>, JournalError> {
        let size = Self::encoded_len_for(self.records.len())?;
        let mut out = Vec::new();
        out.try_reserve_exact(size).map_err(|_| Error::Capacity)?;
        out.extend_from_slice(b"GUR1");
        out.extend_from_slice(&local);
        out.extend_from_slice(&self.highwater.to_be_bytes());
        out.extend_from_slice(
            &u32::try_from(self.records.len())
                .map_err(|_| Error::TooLarge)?
                .to_be_bytes(),
        );
        for record in &self.records {
            out.extend_from_slice(&record.peer);
            out.extend_from_slice(&record.monotonic.to_be_bytes());
        }
        let checksum = gnunet_hash::hash256(&out);
        out.extend_from_slice(&checksum);
        Ok(out)
    }
    pub(super) fn decode(
        input: &[u8],
        local: PeerId,
        maximum: usize,
    ) -> Result<Self, JournalError> {
        if input.len() < HEADER + CHECKSUM || input.get(..4) != Some(b"GUR1") {
            return Err(Error::Storage.into());
        }
        if input.get(4..36) != Some(local.as_slice()) {
            return Err(Error::Authentication.into());
        }
        let count =
            u32::from_be_bytes(input[44..48].try_into().map_err(|_| Error::Truncated)?) as usize;
        let length = Self::encoded_len_for(count)?;
        if count > maximum || input.len() != length {
            return Err(Error::Storage.into());
        }
        if input[length - CHECKSUM..] != gnunet_hash::hash256(&input[..length - CHECKSUM]) {
            return Err(Error::Storage.into());
        }
        let mut records = reserve_records(count)?;
        for raw in input[HEADER..length - CHECKSUM]
            .as_chunks::<RECORD_BYTES>()
            .0
        {
            let peer = raw[..32].try_into().map_err(|_| Error::Truncated)?;
            if records
                .last()
                .is_some_and(|previous: &Record| previous.peer >= peer)
            {
                return Err(Error::Storage.into());
            }
            records.push(Record {
                peer,
                monotonic: u64::from_be_bytes(raw[32..].try_into().map_err(|_| Error::Truncated)?),
            });
        }
        Ok(Self {
            highwater: u64::from_be_bytes(input[36..44].try_into().map_err(|_| Error::Truncated)?),
            records,
        })
    }
}

fn reserve_records(count: usize) -> Result<Vec<Record>, Error> {
    let mut records = Vec::new();
    records
        .try_reserve_exact(count)
        .map_err(|_| Error::Capacity)?;
    Ok(records)
}
