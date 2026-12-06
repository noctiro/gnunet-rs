//! Bounded private snapshot codec and independent ordinary-artifact validation.
use super::{
    HEADER, MAX_BYTES, MAX_RECORDS, ManagedQuota, Origin, ROW_METADATA_BYTES, allocate_sequence,
    tcp_replay_monotime,
};
use gnunet_eddsa::EddsaPublicKey;
use gnunet_peerstore::Row;
use gnunet_resources::try_reserve_bounded;
use gnunet_transport::{PeerId, own_wire};
use gnunet_types::Error;
use gnunet_wire::official::peerstore::{
    Envelope, HELLO_KEY, HELLO_SUBSYSTEM, RECORD_PREFIX, Record as WireRecord, Response,
};
use std::num::NonZeroU64;

const MAGIC: &[u8; 4] = b"GPS4";

pub(super) fn canonical_envelope(record: WireRecord<'_>) -> Envelope<'_> {
    Envelope {
        rid: 0,
        options: 0,
        reserved: 0,
        record,
    }
}

fn copy_bytes(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    out.try_reserve_exact(bytes.len())
        .map_err(|_| Error::Capacity)?;
    out.extend_from_slice(bytes);
    Ok(out)
}
pub(super) fn input_record_bytes(
    value: usize,
    subsystem: usize,
    key: usize,
) -> Result<usize, Error> {
    // The owned storage model has both strings, including an on-wire NUL each.
    let wire_bytes = (RECORD_PREFIX + 2)
        .checked_add(subsystem)
        .and_then(|n| n.checked_add(key))
        .and_then(|n| n.checked_add(value))
        .ok_or(Error::Capacity)?;
    if wire_bytes > usize::from(u16::MAX) {
        return Err(Error::TooLarge);
    }
    Ok(wire_bytes + ROW_METADATA_BYTES)
}
// All offsets name ranges of the original canonical frame. The scalar
// fields are kept inline so scans can filter without decoding that frame again.
#[derive(Clone, Copy)]
struct Stored {
    sequence: NonZeroU64,
    origin: Origin,
    peer: [u8; 32],
    expiry: u64,
    offset: u32,
    frame_len: u16,
    subsystem_len: u16,
    key_len: u16,
}
impl Stored {
    fn new(
        sequence: NonZeroU64,
        origin: Origin,
        offset: usize,
        frame_len: usize,
        record: WireRecord<'_>,
    ) -> Result<Self, Error> {
        let (Some(subsystem), Some(key)) = (record.subsystem, record.key) else {
            return Err(Error::Malformed);
        };
        Ok(Self {
            sequence,
            origin,
            peer: record.peer,
            expiry: record.expiry,
            offset: offset.try_into().map_err(|_| Error::Capacity)?,
            frame_len: frame_len.try_into().map_err(|_| Error::TooLarge)?,
            subsystem_len: subsystem.len().try_into().map_err(|_| Error::TooLarge)?,
            key_len: key.len().try_into().map_err(|_| Error::TooLarge)?,
        })
    }

    fn length(&self) -> usize {
        ROW_METADATA_BYTES + usize::from(self.frame_len)
    }

    fn encoded<'a>(&self, raw: &'a [u8]) -> &'a [u8] {
        let offset = self.offset as usize;
        &raw[offset..offset + self.length()]
    }

    fn record<'a>(&self, raw: &'a [u8]) -> WireRecord<'a> {
        let encoded = self.encoded(raw);
        let subsystem_start = ROW_METADATA_BYTES + RECORD_PREFIX;
        let subsystem_end = subsystem_start + usize::from(self.subsystem_len);
        let key_start = subsystem_end + 1;
        let key_end = key_start + usize::from(self.key_len);
        WireRecord {
            peer: self.peer,
            expiry: self.expiry,
            subsystem: Some(&encoded[subsystem_start..subsystem_end]),
            key: Some(&encoded[key_start..key_end]),
            value: &encoded[key_end + 1..],
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Entry<'a> {
    index: &'a Stored,
    raw: &'a [u8],
}
impl<'a> Entry<'a> {
    pub(super) fn origin(self) -> Origin {
        self.index.origin
    }

    pub(super) fn expiry(self) -> u64 {
        self.index.expiry
    }

    pub(super) fn record(self) -> WireRecord<'a> {
        self.index.record(self.raw)
    }

    pub(super) fn row(self) -> Row<'a> {
        Row {
            sequence: self.index.sequence.get(),
            record: self.record(),
        }
    }
}

pub(super) struct NewRow<'a> {
    origin: Origin,
    record: WireRecord<'a>,
    prefix: [u8; RECORD_PREFIX],
    length: usize,
}
impl<'a> NewRow<'a> {
    pub(super) fn new(origin: Origin, record: WireRecord<'a>) -> Result<Self, Error> {
        if record.subsystem.is_none() || record.key.is_none() {
            return Err(Error::Malformed);
        }
        let encoding = canonical_envelope(record).prepare_record()?;
        Ok(Self {
            origin,
            record,
            prefix: encoding.prefix()?,
            length: ROW_METADATA_BYTES + encoding.encoded_len(),
        })
    }

    fn append(&self, sequence: NonZeroU64, out: &mut Vec<u8>) -> Result<Stored, Error> {
        let index = Stored::new(
            sequence,
            self.origin,
            out.len(),
            self.length - ROW_METADATA_BYTES,
            self.record,
        )?;
        out.extend_from_slice(&sequence.get().to_be_bytes());
        out.extend_from_slice(&[self.origin as u8, 0, 0, 0]);
        out.extend_from_slice(&self.prefix);
        if let Some(subsystem) = self.record.subsystem {
            out.extend_from_slice(subsystem);
            out.push(0);
        }
        if let Some(key) = self.record.key {
            out.extend_from_slice(key);
            out.push(0);
        }
        out.extend_from_slice(self.record.value);
        Ok(index)
    }
}

#[derive(Default)]
struct Partition {
    count: usize,
    bytes: usize,
}
#[derive(Default)]
struct Inventory {
    public: Partition,
    managed: Partition,
}
impl Inventory {
    fn admit(
        &mut self,
        origin: Origin,
        bytes: usize,
        quota: Option<ManagedQuota>,
    ) -> Result<(), Error> {
        let partition = match origin {
            Origin::Public => &mut self.public,
            Origin::Address | Origin::Hello => &mut self.managed,
        };
        partition.count += 1;
        partition.bytes = partition.bytes.checked_add(bytes).ok_or(Error::Capacity)?;
        if self.public.count + self.managed.count > MAX_RECORDS
            || self.length()? > MAX_BYTES
            || quota.is_some_and(|q| {
                self.managed.count > q.records
                    || self.managed.bytes > q.bytes
                    || self.public.count > MAX_RECORDS - q.records
                    || self.public.bytes > MAX_BYTES - HEADER - q.bytes
            })
        {
            return Err(Error::Capacity);
        }
        Ok(())
    }

    fn length(&self) -> Result<usize, Error> {
        self.public
            .bytes
            .checked_add(self.managed.bytes)
            .and_then(|n| n.checked_add(HEADER))
            .ok_or(Error::Capacity)
    }
}

pub(super) struct Snapshot {
    generation: u64,
    pub(super) highwater: u64,
    pub(super) sequence: u64,
    rows: Vec<Stored>,
    raw: Vec<u8>,
}

// A timestamp reservation changes only the header. The committed row image
// stays immutable until the original transaction has a known outcome.
pub(super) enum Candidate {
    Rows(Snapshot),
    Timestamp(Timestamp),
}

pub(super) struct Timestamp {
    header: [u8; HEADER],
    generation: u64,
    highwater: u64,
}

impl Candidate {
    pub(super) fn parts<'a>(&'a self, original: &'a Snapshot) -> [&'a [u8]; 2] {
        match self {
            Self::Rows(snapshot) => [snapshot.bytes(), &[]],
            Self::Timestamp(timestamp) => [&timestamp.header, &original.bytes()[HEADER..]],
        }
    }

    pub(super) fn publish(self, original: &mut Snapshot) {
        match self {
            Self::Rows(snapshot) => *original = snapshot,
            Self::Timestamp(timestamp) => {
                original.raw[..HEADER].copy_from_slice(&timestamp.header);
                original.generation = timestamp.generation;
                original.highwater = timestamp.highwater;
            }
        }
    }
}

impl Snapshot {
    pub(super) fn empty() -> Result<Self, Error> {
        Ok(Self {
            generation: 0,
            highwater: 0,
            sequence: 0,
            rows: Vec::new(),
            raw: copy_bytes(&header(0, 0, 0, 0)?)?,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.raw
    }

    pub(super) const fn generation(&self) -> u64 {
        self.generation
    }

    pub(super) fn after(&self, sequence: u64) -> impl Iterator<Item = Entry<'_>> {
        let first = self.rows.partition_point(|r| r.sequence.get() <= sequence);
        self.rows[first..].iter().map(|index| self.entry(index))
    }

    fn entry<'a>(&'a self, index: &'a Stored) -> Entry<'a> {
        Entry {
            index,
            raw: &self.raw,
        }
    }

    pub(super) fn check_quota(&self, quota: ManagedQuota) -> Result<(), Error> {
        let mut inventory = Inventory::default();
        for row in &self.rows {
            inventory.admit(row.origin, row.length(), Some(quota))?;
        }
        Ok(())
    }

    pub(super) fn rewrite(
        &self,
        mut keep: impl FnMut(Entry<'_>) -> bool,
        additions: &[NewRow<'_>],
        quota: Option<ManagedQuota>,
    ) -> Result<Self, Error> {
        let generation = self.generation.checked_add(1).ok_or(Error::Overflow)?;
        let highwater = self.highwater;
        let mut inventory = Inventory::default();
        let mut rows = Vec::new();
        for row in self.rows.iter().filter(|row| keep(self.entry(row))) {
            inventory.admit(row.origin, row.length(), quota)?;
            try_reserve_bounded(&mut rows, MAX_RECORDS, 1)?;
            rows.push(*row);
        }
        for input in additions {
            inventory.admit(input.origin, input.length, quota)?;
        }
        let count = rows.len() + additions.len();
        let sequence = self
            .sequence
            .checked_add(additions.len() as u64)
            .ok_or(Error::Overflow)?;
        try_reserve_bounded(&mut rows, MAX_RECORDS, additions.len())?;
        let mut raw = Vec::new();
        raw.try_reserve_exact(inventory.length()?)
            .map_err(|_| Error::Capacity)?;
        raw.extend_from_slice(&header(generation, highwater, sequence, count)?);
        for row in &mut rows {
            let offset = raw.len().try_into().map_err(|_| Error::Capacity)?;
            raw.extend_from_slice(row.encoded(&self.raw));
            row.offset = offset;
        }
        let mut last = self.sequence;
        for input in additions {
            rows.push(input.append(allocate_sequence(&mut last)?, &mut raw)?);
        }
        Ok(Self {
            generation,
            highwater,
            sequence,
            rows,
            raw,
        })
    }

    pub(super) fn reserve_timestamp(&self, highwater: u64) -> Result<Candidate, Error> {
        if highwater <= self.highwater {
            return Err(Error::Replay);
        }
        let generation = self.generation.checked_add(1).ok_or(Error::Overflow)?;
        Ok(Candidate::Timestamp(Timestamp {
            header: header(generation, highwater, self.sequence, self.rows.len())?,
            generation,
            highwater,
        }))
    }
}

fn header(
    generation: u64,
    highwater: u64,
    sequence: u64,
    count: usize,
) -> Result<[u8; HEADER], Error> {
    let count = u32::try_from(count).map_err(|_| Error::Capacity)?;
    let mut raw = [0; HEADER];
    raw[..4].copy_from_slice(MAGIC);
    raw[4..12].copy_from_slice(&generation.to_be_bytes());
    raw[12..20].copy_from_slice(&highwater.to_be_bytes());
    raw[20..28].copy_from_slice(&sequence.to_be_bytes());
    raw[28..].copy_from_slice(&count.to_be_bytes());
    Ok(raw)
}

pub(super) fn decode_snapshot(
    raw: Vec<u8>,
    hello_profile: gnunet_hello::SignatureProfile,
) -> Result<Snapshot, Error> {
    if !(HEADER..=MAX_BYTES).contains(&raw.len()) || raw.get(..4) != Some(MAGIC) {
        return Err(Error::Storage);
    }
    let generation = u64::from_be_bytes(raw[4..12].try_into().map_err(|_| Error::Storage)?);
    let highwater = u64::from_be_bytes(raw[12..20].try_into().map_err(|_| Error::Storage)?);
    let sequence = u64::from_be_bytes(raw[20..28].try_into().map_err(|_| Error::Storage)?);
    let count = u32::from_be_bytes(raw[28..32].try_into().map_err(|_| Error::Storage)?) as usize;
    if generation == 0 || count > MAX_RECORDS {
        return Err(Error::Storage);
    }
    let mut rows = Vec::new();
    rows.try_reserve_exact(count).map_err(|_| Error::Capacity)?;
    let mut offset = HEADER;
    let mut last = 0;
    for _ in 0..count {
        let row_start = offset;
        let metadata = raw
            .get(offset..offset + ROW_METADATA_BYTES)
            .ok_or(Error::Storage)?;
        let number = u64::from_be_bytes(metadata[..8].try_into().map_err(|_| Error::Storage)?);
        let current = NonZeroU64::new(number)
            .filter(|n| n.get() > last && n.get() <= sequence)
            .ok_or(Error::Storage)?;
        last = number;
        let tag = &metadata[8..];
        if tag[1..] != [0, 0, 0] {
            return Err(Error::Storage);
        }
        let origin = match tag[0] {
            0 => Origin::Public,
            1 => Origin::Address,
            2 => Origin::Hello,
            _ => return Err(Error::Storage),
        };
        offset += ROW_METADATA_BYTES;
        let length = usize::from(u16::from_be_bytes(
            raw.get(offset..offset + 2)
                .ok_or(Error::Storage)?
                .try_into()
                .map_err(|_| Error::Storage)?,
        ));
        let end = offset.checked_add(length).ok_or(Error::Storage)?;
        let frame = raw.get(offset..end).ok_or(Error::Storage)?;
        let Response::Record(envelope) = Response::decode(frame)? else {
            return Err(Error::Storage);
        };
        // Reject noncanonical metadata and strings with an early NUL. The
        // canonical prefix covers type, length, request fields and both sizes.
        if frame.get(..RECORD_PREFIX) != Some(&canonical_envelope(envelope.record).record_prefix()?)
        {
            return Err(Error::Storage);
        }
        let record = envelope.record;
        if origin == Origin::Address {
            if record.subsystem != Some(own_wire::SUBSYSTEM) || record.key != Some(own_wire::KEY) {
                return Err(Error::Storage);
            }
            let address = own_wire::AddressRecord::parse(record.value)?;
            address.verify(EddsaPublicKey::from_bytes(record.peer))?;
            if address.generated > highwater {
                return Err(Error::Replay);
            }
        } else if origin == Origin::Hello
            && (record.subsystem != Some(HELLO_SUBSYSTEM)
                || record.key != Some(HELLO_KEY)
                || validate_hello(PeerId(record.peer), record.value, 0, hello_profile)?
                    != record.expiry)
        {
            return Err(Error::Storage);
        }
        tcp_replay_monotime(record)?;
        rows.push(Stored::new(current, origin, row_start, length, record)?);
        offset = end;
    }
    if offset != raw.len() {
        return Err(Error::Storage);
    }
    Ok(Snapshot {
        generation,
        highwater,
        sequence,
        rows,
        raw,
    })
}
pub(super) fn validate_hello(
    peer: PeerId,
    value: &[u8],
    now: u64,
    hello_profile: gnunet_hello::SignatureProfile,
) -> Result<u64, Error> {
    if value.len() > usize::from(u16::MAX) {
        return Err(Error::TooLarge);
    }
    let bytes = value
        .len()
        .checked_sub(gnunet_hello::MESSAGE_FIXED_LEN)
        .ok_or(Error::Malformed)?;
    let mut scratch = Vec::new();
    scratch
        .try_reserve_exact(bytes)
        .map_err(|_| Error::Capacity)?;
    scratch.resize(bytes, 0);
    let hello = gnunet_hello::Hello::parse_message(
        value,
        None,
        &mut scratch,
        gnunet_hello::Limits {
            maximum_input_bytes: u16::MAX as usize,
            maximum_address_bytes: bytes,
            maximum_addresses: u16::MAX as usize,
        },
    )?;
    if hello.peer().as_bytes() != &peer.0 || hello.addresses().next().is_none() {
        return Err(Error::Authentication);
    }
    hello.verify_at(hello_profile, gnunet_hello::AbsoluteTime::from_micros(now))?;
    Ok(gnunet_hello::message_expiration(value)?.as_micros())
}
