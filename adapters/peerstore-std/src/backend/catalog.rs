//! Live records in UID order, retaining one canonical frame per record.

mod lookup;
mod rows;
#[cfg(test)]
mod tests;

use gnunet_peerstore::{Envelope, Filter, Record, Request, Row, ScanRow, StoreFrame};
use gnunet_types::Error;
use gnunet_wire::official::{
    FrameStorage, HEADER_LEN, OwnedFrame, SharedFrame,
    peerstore::{RECORD_PREFIX, RecordEncoding},
};
use lookup::{Lookup, Member, Namespace};
use rows::{Admission, Removal, Rows};
use std::{ops::Range, slice};

const PEER: Range<usize> = HEADER_LEN..HEADER_LEN + 32;
const EXPIRY: Range<usize> = PEER.end..PEER.end + size_of::<u64>();
const STARTING_ROWS: usize = 4;

#[derive(Clone, Copy)]
pub(super) enum Mode {
    Multiple,
    Replace,
}

impl Mode {
    pub(super) const fn from_replace(replace: bool) -> Self {
        if replace {
            Self::Replace
        } else {
            Self::Multiple
        }
    }

    fn options(self) -> u32 {
        match self {
            Self::Multiple => 0,
            Self::Replace => 1,
        }
    }
}

pub(super) enum Input<'a> {
    Record(Record<'a>, Mode),
    Frame(&'a StoreFrame),
}

struct Strings {
    subsystem_end: u16,
    value_start: u16,
}

impl Strings {
    fn canonical(record: Record<'_>, length: usize) -> Option<Self> {
        let subsystem_end = RECORD_PREFIX.checked_add(record.subsystem?.len())?;
        let value_start = subsystem_end
            .checked_add(record.key?.len())?
            .checked_add(2)?;
        // The general IPC decoder allows a first NUL before the field's end.
        // A WAL row has exactly one terminator per field and no padding.
        if value_start.checked_add(record.value.len())? != length {
            return None;
        }
        Some(Self {
            subsystem_end: u16::try_from(subsystem_end).ok()?,
            value_start: u16::try_from(value_start).ok()?,
        })
    }
}

enum RecordBytes {
    Canonical(FrameStorage),
    Ingress(SharedFrame),
}

impl RecordBytes {
    fn encode(record: &RecordEncoding<'_>) -> Result<Self, Error> {
        Ok(Self::Canonical(record.encode_owned()?.into()))
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Self::Canonical(frame) => frame.bytes(),
            Self::Ingress(frame) => frame.bytes(),
        }
    }

    fn try_share(&mut self) -> Result<SharedFrame, Error> {
        match self {
            Self::Canonical(frame) => frame.try_share(),
            Self::Ingress(frame) => Ok(frame.clone()),
        }
    }
}

/// A durable STORE encoded as one slice or a canonical prefix and retained tail.
pub(super) enum JournalRecord<'a> {
    Contiguous(&'a [u8]),
    Split {
        prefix: [u8; RECORD_PREFIX],
        tail: &'a [u8],
    },
}

impl JournalRecord<'_> {
    pub(super) fn parts(&self) -> [&[u8]; 2] {
        match self {
            Self::Contiguous(bytes) => [bytes, &[]],
            Self::Split { prefix, tail } => [prefix, tail],
        }
    }
}

pub(super) struct Stored {
    sequence: u64,
    frame: RecordBytes,
    strings: Strings,
    mode: Mode,
}

impl Stored {
    pub(super) fn load(sequence: u64, frame: Vec<u8>) -> Result<Self, Error> {
        let Request::Store(envelope) = Request::decode(&frame)? else {
            return Err(Error::Storage);
        };
        let mode = match envelope.options {
            0 => Mode::Multiple,
            1 => Mode::Replace,
            _ => return Err(Error::Storage),
        };
        if envelope.rid != 0 || envelope.reserved != 0 {
            return Err(Error::Storage);
        }
        let strings = Strings::canonical(envelope.record, frame.len()).ok_or(Error::Storage)?;
        Ok(Self {
            sequence,
            frame: RecordBytes::Canonical(OwnedFrame::new(frame).into()),
            strings,
            mode,
        })
    }

    pub(super) fn sequence(&self) -> u64 {
        self.sequence
    }

    pub(super) fn journal_record(&self) -> Result<JournalRecord<'_>, Error> {
        match &self.frame {
            RecordBytes::Ingress(frame) => {
                let prefix = self.envelope().store_prefix()?;
                Ok(JournalRecord::Split {
                    prefix,
                    tail: &frame.bytes()[RECORD_PREFIX..],
                })
            }
            _ => Ok(JournalRecord::Contiguous(self.frame.bytes())),
        }
    }

    fn len(&self) -> usize {
        self.frame.bytes().len()
    }

    fn envelope(&self) -> Envelope<'_> {
        Envelope {
            rid: 0,
            options: self.mode.options(),
            reserved: 0,
            record: self.record(),
        }
    }

    fn peer(&self) -> &[u8] {
        &self.frame.bytes()[PEER]
    }

    pub(super) fn expiry(&self) -> u64 {
        let bytes = &self.frame.bytes()[EXPIRY];
        u64::from_be_bytes(std::array::from_fn(|i| bytes[i]))
    }

    fn subsystem(&self) -> &[u8] {
        &self.frame.bytes()[RECORD_PREFIX..usize::from(self.strings.subsystem_end)]
    }

    fn key(&self) -> &[u8] {
        &self.frame.bytes()
            [usize::from(self.strings.subsystem_end) + 1..usize::from(self.strings.value_start) - 1]
    }

    fn value(&self) -> &[u8] {
        &self.frame.bytes()[usize::from(self.strings.value_start)..]
    }

    pub(super) fn record(&self) -> Record<'_> {
        let peer = self.peer();
        Record {
            peer: std::array::from_fn(|i| peer[i]),
            expiry: self.expiry(),
            subsystem: Some(self.subsystem()),
            key: Some(self.key()),
            value: self.value(),
        }
    }

    pub(super) const fn mode(&self) -> Mode {
        self.mode
    }

    fn matches(&self, filter: &Filter<'_>) -> bool {
        filter.peer.as_ref().is_none_or(|peer| self.peer() == peer)
            && filter
                .subsystem
                .is_none_or(|subsystem| self.subsystem() == subsystem)
            && filter.key.is_none_or(|key| self.key() == key)
    }

    fn identity(&self) -> RecordKey<'_> {
        RecordKey {
            peer: self.peer(),
            namespace: self.namespace(),
        }
    }

    fn namespace(&self) -> Namespace<'_> {
        Namespace {
            subsystem: self.subsystem(),
            key: self.key(),
        }
    }
}

#[derive(Clone, Copy)]
struct RecordKey<'a> {
    peer: &'a [u8],
    namespace: Namespace<'a>,
}

impl RecordKey<'_> {
    fn matches(self, row: &Stored) -> bool {
        row.peer() == self.peer
            && row.subsystem() == self.namespace.subsystem
            && row.key() == self.namespace.key
    }
}

pub(super) struct Catalog {
    rows: Rows,
    lookup: Lookup,
}

/// Recovery owns the UID table before building the peer index.
pub(super) struct Recovery(Rows);

impl Recovery {
    pub(super) const fn new(records: usize, bytes: usize) -> Self {
        Self(Rows::new(records, bytes))
    }

    pub(super) fn append(&mut self, row: Stored) -> Result<(), Error> {
        let admission = self.0.admit(row.len(), Removal::default())?;
        self.0.install(row, admission, |_| {});
        Ok(())
    }

    #[cfg(feature = "sqlite")]
    pub(super) fn restore_record(
        &mut self,
        sequence: u64,
        record: Record<'_>,
    ) -> Result<(), Error> {
        let mode = Mode::Multiple;
        let encoding = Envelope {
            rid: 0,
            options: mode.options(),
            reserved: 0,
            record,
        }
        .prepare_store()?;
        let length = encoding.encoded_len();
        let strings = Strings::canonical(record, length).ok_or(Error::InvalidInput)?;
        let admission = self.0.admit(length, Removal::default())?;
        let frame = RecordBytes::encode(&encoding)?;
        self.0.install(
            Stored {
                sequence,
                frame,
                strings,
                mode,
            },
            admission,
            |_| {},
        );
        Ok(())
    }

    pub(super) fn expire(&mut self, now: u64) -> usize {
        self.0.expire(now, |_| {})
    }

    pub(super) fn finish(mut self) -> Result<Catalog, Error> {
        self.0.reclaim_capacity();
        let lookup = Lookup::from_rows(&self.0.ordered)?;
        Ok(Catalog {
            rows: self.0,
            lookup,
        })
    }
}

enum CandidatePositions<'a> {
    Sequential(Range<usize>),
    Indexed {
        rows: &'a [Stored],
        members: slice::Iter<'a, Member>,
    },
}

impl Iterator for CandidatePositions<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        match self {
            Self::Sequential(positions) => positions.next(),
            Self::Indexed { rows, members } => members.find_map(|member| {
                rows.binary_search_by_key(&member.sequence, Stored::sequence)
                    .ok()
            }),
        }
    }
}

/// A write validated against the current catalog, including any row allocation.
/// The exclusive borrow prevents another edit before durable publication.
pub(super) struct Store<'a> {
    catalog: &'a mut Catalog,
    row: Stored,
    admission: Admission,
}

impl Store<'_> {
    pub(super) fn commit(
        self,
        append: impl FnOnce(&[Stored], &Stored, usize) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let rows = self.catalog.rows();
        let replaced = rows.len() + 1 - self.admission.records;
        append(rows, &self.row, replaced)?;
        self.install();
        Ok(())
    }

    fn install(self) {
        let previous_len = self.catalog.rows.ordered.len();
        self.catalog.install(self.row, self.admission);
        if self.catalog.rows.ordered.len() < previous_len {
            self.catalog.reclaim_capacity();
        }
    }
}

fn reserve_rows<T>(rows: &mut Vec<T>, needed: usize, limit: usize) -> Result<(), Error> {
    if needed > rows.capacity() {
        let target = rows
            .capacity()
            .saturating_mul(2)
            .max(STARTING_ROWS)
            .max(needed)
            .min(limit);
        rows.try_reserve_exact(target - rows.len())
            .map_err(|_| Error::Capacity)?;
    }
    Ok(())
}

impl Catalog {
    #[cfg(test)]
    pub(super) fn new(records: usize, bytes: usize) -> Self {
        Self {
            rows: Rows::new(records, bytes),
            lookup: Lookup::default(),
        }
    }

    pub(super) fn rows(&self) -> &[Stored] {
        &self.rows.ordered
    }

    fn admit(&mut self, length: usize, mode: Mode, key: RecordKey<'_>) -> Result<Admission, Error> {
        let removal = match mode {
            Mode::Multiple => Removal::default(),
            Mode::Replace => self
                .rows
                .matching(key, self.peer_positions(key.peer, Some(key.namespace), 0)),
        };
        let admission = self.rows.admit(length, removal)?;
        self.lookup.reserve(admission.records, self.rows.limit)?;
        Ok(admission)
    }

    fn install(&mut self, row: Stored, admission: Admission) {
        let membership = self.lookup.membership(row.identity(), row.sequence);
        {
            let mut retirement = self.lookup.retire();
            self.rows
                .install(row, admission, |prior| retirement.mark(prior));
        }
        self.lookup.insert(membership);
    }

    pub(super) fn restore(&mut self, row: Stored) -> Result<(), Error> {
        let admission = self.admit(row.len(), row.mode(), row.identity())?;
        self.install(row, admission);
        Ok(())
    }

    pub(super) fn prepare(&mut self, sequence: u64, input: Input<'_>) -> Result<Store<'_>, Error> {
        let (record, mode, backing) = match input {
            Input::Record(record, mode) => (record, mode, None),
            Input::Frame(frame) => {
                let envelope = frame.envelope()?;
                (
                    envelope.record,
                    Mode::from_replace(envelope.options == 1),
                    Some(frame.backing()),
                )
            }
        };
        let (Some(subsystem), Some(key)) = (record.subsystem, record.key) else {
            return Err(Error::InvalidInput);
        };
        let encoding = Envelope {
            rid: 0,
            options: mode.options(),
            reserved: 0,
            record,
        }
        .prepare_store()?;
        let length = encoding.encoded_len();
        let strings = Strings::canonical(record, length).ok_or(Error::InvalidInput)?;
        let key = RecordKey {
            peer: &record.peer,
            namespace: Namespace { subsystem, key },
        };
        let admission = self.admit(length, mode, key)?;
        let frame = if let Some(source) = backing.filter(|frame| {
            // Matching the canonical length proves neither string is padded.
            frame.bytes().len() == length && frame.retained_bytes() == length
        }) {
            RecordBytes::Ingress(source.clone())
        } else {
            RecordBytes::encode(&encoding)?
        };
        Ok(Store {
            catalog: self,
            row: Stored {
                sequence,
                frame,
                strings,
                mode,
            },
            admission,
        })
    }

    #[cfg(any(feature = "bootstrap", test))]
    pub(super) fn contains(&self, record: Record<'_>) -> bool {
        let namespace = record
            .subsystem
            .zip(record.key)
            .map(|(subsystem, key)| Namespace { subsystem, key });
        self.peer_positions(&record.peer, namespace, 0)
            .any(|index| self.rows.ordered[index].record() == record)
    }

    pub(super) fn next(&self, filter: Filter<'_>, after: u64) -> Option<Row<'_>> {
        let row = &self.rows.ordered[self.next_index(filter, after)?];
        Some(Row {
            sequence: row.sequence,
            record: row.record(),
        })
    }

    pub(super) fn scan(
        &mut self,
        filter: Filter<'_>,
        after: u64,
    ) -> Result<Option<ScanRow>, Error> {
        let Some(index) = self.next_index(filter, after) else {
            return Ok(None);
        };
        let row = &mut self.rows.ordered[index];
        ScanRow::from_store(row.sequence, row.frame.try_share()?).map(Some)
    }

    fn next_index(&self, filter: Filter<'_>, after: u64) -> Option<usize> {
        let rows = self.rows();
        if let Some(peer) = &filter.peer {
            let members = self.lookup.peer(peer, after);
            let (first, tail) = members.split_first()?;
            if let Ok(row) = rows.binary_search_by_key(&first.sequence, Stored::sequence)
                && rows[row].matches(&filter)
            {
                return Some(row);
            }
            let after = first.sequence;
            let candidates = Lookup::narrower(tail, || {
                self.lookup
                    .namespace(rows, Namespace::selected(&filter)?, after)
            });
            return self
                .positions(candidates, after)
                .find(|&index| rows[index].matches(&filter));
        }
        let start = rows.partition_point(|row| row.sequence <= after);
        let head = rows.get(start)?;
        // Dense iteration can return the immediately following UID without hashing.
        if head.matches(&filter) {
            return Some(start);
        }
        let candidates = Namespace::selected(&filter)
            .and_then(|key| self.lookup.namespace(rows, key, head.sequence));
        let mut positions = match candidates {
            Some(members) => self.positions(members, head.sequence),
            None => CandidatePositions::Sequential(start + 1..rows.len()),
        };
        positions.find(|&index| rows[index].matches(&filter))
    }

    fn peer_positions(
        &self,
        peer: &[u8],
        namespace: Option<Namespace<'_>>,
        after: u64,
    ) -> CandidatePositions<'_> {
        let peers = self.lookup.peer(peer, after);
        let candidates =
            Lookup::narrower(peers, || self.lookup.existing_namespace(namespace?, after));
        self.positions(candidates, after)
    }

    fn positions<'a>(&'a self, members: &'a [Member], after: u64) -> CandidatePositions<'a> {
        let rows = self.rows();
        if members.is_empty() {
            return CandidatePositions::Sequential(0..0);
        }
        if members.len() > 1 {
            let start = rows.partition_point(|row| row.sequence <= after);
            let remaining = rows.len() - start;
            let comparisons = (usize::BITS - rows.len().leading_zeros()) as usize;
            // Resolving the whole candidate set can cost more than scanning
            // the original UID suffix when the selector covers most of it.
            if members.len().saturating_mul(comparisons) > remaining {
                return CandidatePositions::Sequential(start..rows.len());
            }
        }
        CandidatePositions::Indexed {
            rows,
            members: members.iter(),
        }
    }

    pub(super) fn has_expired(&mut self, now: u64) -> bool {
        self.rows.has_expired(now)
    }

    pub(super) fn expire(&mut self, now: u64) -> usize {
        let removed = self.remove_expired(now);
        if removed != 0 {
            self.reclaim_capacity();
        }
        removed
    }

    pub(super) fn remove_expired(&mut self, now: u64) -> usize {
        let mut retirement = self.lookup.retire();
        self.rows.expire(now, |row| retirement.mark(row))
    }

    pub(super) fn reclaim_capacity(&mut self) {
        self.rows.reclaim_capacity();
        self.lookup.reclaim_capacity();
    }
}
