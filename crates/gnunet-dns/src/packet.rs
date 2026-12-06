use crate::record::Write;
use crate::{
    AbsoluteTime, Arena, Cert, Error, Flags, HEADER_LEN, Header, Limits, MAX_WIRE_NAME_LENGTH, Mx,
    Name, Opt, RData, Record, Soa, Srv, Type, Uri, edns::Observation, ttl_expiration,
};

mod names;
#[cfg(feature = "alloc")]
mod scratch;
mod storage;
#[cfg(feature = "alloc")]
pub use scratch::{PacketDecodeError, PacketScratch};
use storage::{Borrowed, ExpansionBudget, Storage};

// MINFO can materialize an owner, two RDATA names and both names together.
const MAX_EXPANDED_NAMES_PER_RECORD: usize = 5;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// DNS query name, type and class.
pub struct Query<'a> {
    /// Record owner or query name, retaining original wire label octets.
    pub name: Name<'a>,
    /// Lossless DNS type number.
    pub kind: Type,
    /// Lossless DNS class number.
    pub class: u16,
}
impl<'a> Query<'a> {
    const TYPE_AND_CLASS_LEN: usize = 2 * core::mem::size_of::<u16>();
    pub(crate) const MIN_ENCODED_LEN: usize = Name::ROOT.wire_len() + Self::TYPE_AND_CLASS_LEN;

    /// Maximum encoded size of an uncompressed question, excluding the DNS header.
    pub const MAX_ENCODED_LEN: usize = MAX_WIRE_NAME_LENGTH + Self::TYPE_AND_CLASS_LEN;

    /// Empty placeholder for caller-owned object slots.
    pub const EMPTY: Self = Self {
        name: Name::ROOT,
        kind: Type(0),
        class: 0,
    };
    /// Compute checked encoded byte length before any output mutation.
    pub const fn encoded_len(self) -> usize {
        self.name.wire_len() + Self::TYPE_AND_CLASS_LEN
    }
    /// Preflight and encode the complete value; errors preserve the complete output slice.
    pub fn encode(self, out: &mut [u8]) -> Result<usize, Error> {
        let n = self.encoded_len();
        if out.len() < n {
            return Err(Error::Capacity);
        }
        let mut w = Write::new(out);
        self.write(&mut w);
        Ok(n)
    }
    /// Append atomically; errors preserve the complete destination and cursor.
    pub fn encode_at(self, out: &mut [u8], offset: &mut usize) -> Result<usize, Error> {
        let n = self.encoded_len();
        let end = offset.checked_add(n).ok_or(Error::Overflow)?;
        if end > out.len() {
            return Err(Error::Capacity);
        }
        self.encode(&mut out[*offset..end])?;
        *offset = end;
        Ok(n)
    }
    /// Deep-copy every borrowed name/payload into independent caller arena storage.
    pub fn duplicate_into<'t, 'b: 't>(self, a: &mut Arena<'b>) -> Result<Query<'b>, Error> {
        Ok(Query {
            name: self.name.duplicate_into(a)?,
            kind: self.kind,
            class: self.class,
        })
    }
    fn write(self, w: &mut Write<'_>) {
        w.bytes(self.name.wire());
        w.u16(self.kind.0);
        w.u16(self.class);
    }
}
/// Bounded low-level parser. Typed reads commit the cursor only on success;
/// errors may spend work and consume arena storage. Input remains caller-owned.
/// Bounded transactional wire reader with explicit packet context.
pub struct Reader<'i> {
    input: &'i [u8],
    pos: usize,
    end: usize,
    work: usize,
    limits: Limits,
}
impl<'i> Reader<'i> {
    /// Maximum arena space needed by one call to [`Self::record_borrowed`].
    pub const BORROWED_RECORD_SCRATCH_BYTES: usize =
        MAX_EXPANDED_NAMES_PER_RECORD * MAX_WIRE_NAME_LENGTH;

    /// Construct the explicit caller-owned view/state without allocating.
    pub fn new(input: &'i [u8], limits: Limits) -> Result<Self, Error> {
        Self::at(input, 0, input.len(), limits)
    }
    /// Create a bounded Reader with an explicit initial position and logical RDATA end.
    pub fn at(input: &'i [u8], offset: usize, end: usize, limits: Limits) -> Result<Self, Error> {
        if input.len() > limits.maximum_packet_bytes {
            return Err(Error::Capacity);
        }
        if offset > end || end > input.len() {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            input,
            pos: offset,
            end,
            work: limits.maximum_work,
            limits,
        })
    }
    /// Current committed input position.
    pub const fn position(&self) -> usize {
        self.pos
    }
    /// Remaining byte/label/pointer budget.
    pub const fn remaining_work(&self) -> usize {
        self.work
    }
    fn spend(&mut self, n: usize) -> Result<(), Error> {
        self.work = self.work.checked_sub(n).ok_or(Error::Capacity)?;
        Ok(())
    }
    fn take(&mut self, n: usize) -> Result<&'i [u8], Error> {
        let end = self.pos.checked_add(n).ok_or(Error::Overflow)?;
        if end > self.end {
            return Err(Error::Truncated);
        }
        self.spend(n)?;
        let result = &self.input[self.pos..end];
        self.pos = end;
        Ok(result)
    }
    fn u16(&mut self) -> Result<u16, Error> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    /// Expand one bounded name, including native backward/forward compression.
    /// Errors retain the cursor; no out-of-bounds pointer byte is inspected.
    pub fn name<'a>(&mut self, a: &mut Arena<'a>) -> Result<Name<'a>, Error> {
        self.read_name(a)
    }

    /// Read a complete query; errors restore the cursor but may consume arena/work.
    pub fn query<'a>(&mut self, a: &mut Arena<'a>) -> Result<Query<'a>, Error> {
        self.read_query(a)
    }

    /// Read a question, borrowing its name when stored in one contiguous span.
    ///
    /// # Errors
    /// Invalid input or exhausted work/expansion space leave the cursor at the
    /// question start. Work and arena space already spent are not refunded.
    pub fn query_borrowed<'a>(&mut self, a: &mut Arena<'a>) -> Result<Query<'a>, Error>
    where
        'i: 'a,
    {
        self.read_query(&mut Borrowed(a))
    }

    /// Validate a question and advance past it without retaining its name.
    ///
    /// # Errors
    /// Invalid input or exhausted work leaves the cursor at the question start.
    pub fn skip_query(&mut self) -> Result<(), Error> {
        let start = self.pos;
        let result = (|| {
            self.skip_name()?;
            self.u16()?;
            self.u16()?;
            Ok(())
        })();
        if result.is_err() {
            self.pos = start;
        }
        result
    }

    fn read_query<'a>(&mut self, storage: &mut impl Storage<'i, 'a>) -> Result<Query<'a>, Error> {
        let start = self.pos;
        let result = (|| {
            Ok(Query {
                name: self.read_name(storage)?,
                kind: Type(self.u16()?),
                class: self.u16()?,
            })
        })();
        if result.is_err() {
            self.pos = start;
        }
        result
    }
    /// Read one typed RDATA prefix within the explicit Reader end. Low-level
    /// hostname/MX/SOA/SRV reads may leave bytes; record() enforces exact RDLEN.
    /// Compression references retain the whole-packet context.
    pub fn data<'a>(&mut self, kind: Type, a: &mut Arena<'a>) -> Result<RData<'a>, Error> {
        let start = self.pos;
        let result = self.data_inner(kind, a);
        if result.is_err() {
            self.pos = start;
        }
        result
    }
    fn data_inner<'a>(
        &mut self,
        kind: Type,
        storage: &mut impl Storage<'i, 'a>,
    ) -> Result<RData<'a>, Error> {
        Ok(if kind.is_hostname() {
            RData::Hostname(self.read_name(storage)?)
        } else {
            match kind {
                // RFC 1035 domain names can legally use packet compression.
                // Retain their expanded wire bytes without altering the public
                // opaque RDATA representation of these legacy types.
                Type(3 | 4 | 7 | 8 | 9) => RData::Raw(self.read_name(storage)?.wire()),
                Type(14) => {
                    let mailbox = self.read_name(storage)?;
                    let errors = self.read_name(storage)?;
                    let split = mailbox.wire_len();
                    let length = split + errors.wire_len();
                    let mut expanded = [0; 2 * MAX_WIRE_NAME_LENGTH];
                    expanded[..split].copy_from_slice(mailbox.wire());
                    expanded[split..length].copy_from_slice(errors.wire());
                    RData::Raw(storage.expanded(&expanded[..length])?)
                }
                Type::MX => RData::Mx(Mx {
                    preference: self.u16()?,
                    host: self.read_name(storage)?,
                }),
                Type::SRV => RData::Srv(Srv {
                    priority: self.u16()?,
                    weight: self.u16()?,
                    port: self.u16()?,
                    target: self.read_name(storage)?,
                }),
                Type::SOA => RData::Soa(Soa {
                    mname: self.read_name(storage)?,
                    rname: self.read_name(storage)?,
                    serial: self.u32()?,
                    refresh: self.u32()?,
                    retry: self.u32()?,
                    expire: self.u32()?,
                    minimum_ttl: self.u32()?,
                }),
                Type::CERT => {
                    let cert_type = self.u16()?;
                    let key_tag = self.u16()?;
                    let algorithm = self.take(1)?[0];
                    let data = storage.wire(self.take(self.end - self.pos)?)?;
                    RData::Cert(Cert {
                        cert_type,
                        key_tag,
                        algorithm,
                        data,
                    })
                }
                Type::URI => {
                    let priority = self.u16()?;
                    let weight = self.u16()?;
                    let target = storage.wire(self.take(self.end - self.pos)?)?;
                    if target.is_empty() {
                        return Err(Error::Malformed);
                    }
                    RData::Uri(Uri {
                        priority,
                        weight,
                        target,
                    })
                }
                _ => RData::Raw(storage.wire(self.take(self.end - self.pos)?)?),
            }
        })
    }
    /// Read MX preference and name from the bounded RDATA region.
    pub fn mx<'a>(&mut self, arena: &mut Arena<'a>) -> Result<Mx<'a>, Error> {
        match self.data(Type::MX, arena)? {
            RData::Mx(value) => Ok(value),
            _ => Err(Error::Malformed),
        }
    }
    /// Read two SOA names and all five32-bit values.
    pub fn soa<'a>(&mut self, arena: &mut Arena<'a>) -> Result<Soa<'a>, Error> {
        match self.data(Type::SOA, arena)? {
            RData::Soa(value) => Ok(value),
            _ => Err(Error::Malformed),
        }
    }
    /// Read SRV priority, weight, port and target name.
    pub fn srv<'a>(&mut self, arena: &mut Arena<'a>) -> Result<Srv<'a>, Error> {
        match self.data(Type::SRV, arena)? {
            RData::Srv(value) => Ok(value),
            _ => Err(Error::Malformed),
        }
    }
    /// Read an RFC4398 five-octet CERT prefix and complete bounded certificate tail.
    pub fn cert<'a>(&mut self, arena: &mut Arena<'a>) -> Result<Cert<'a>, Error> {
        match self.data(Type::CERT, arena)? {
            RData::Cert(value) => Ok(value),
            _ => Err(Error::Malformed),
        }
    }
    /// Read both URI scalars and the complete nonempty RFC7553 target tail.
    pub fn uri<'a>(&mut self, arena: &mut Arena<'a>) -> Result<Uri<'a>, Error> {
        match self.data(Type::URI, arena)? {
            RData::Uri(value) => Ok(value),
            _ => Err(Error::Malformed),
        }
    }
    /// Read a complete resource record with explicit UTC and exact RDLEN checks.
    pub fn record<'a>(
        &mut self,
        now: AbsoluteTime,
        a: &mut Arena<'a>,
    ) -> Result<Record<'a>, Error> {
        self.record_with_control(now, a).map(|(record, _)| record)
    }

    /// Read and validate one resource record, borrowing unchanged wire fields.
    /// The arena holds only expanded fields. Reset it between records if their
    /// decoded views are no longer needed. Errors retain the cursor but can
    /// spend work or arena space.
    pub fn record_borrowed<'a>(
        &mut self,
        now: AbsoluteTime,
        a: &mut Arena<'a>,
    ) -> Result<Record<'a>, Error>
    where
        'i: 'a,
    {
        self.record_with_control(now, &mut Borrowed(a))
            .map(|(record, _)| record)
    }

    /// Validate a resource record's owner and wire extent without decoding its RDATA.
    ///
    /// # Errors
    /// Invalid names, truncated record fields or exhausted work leave the cursor
    /// at the record start. Type-specific RDATA constraints are not checked.
    pub fn skip_opaque_record(&mut self) -> Result<(), Error> {
        let start = self.pos;
        let result = (|| {
            self.skip_name()?;
            let end = self
                .pos
                .checked_add(Record::FIXED_FIELDS_LEN)
                .ok_or(Error::Overflow)?;
            if end > self.end {
                return Err(Error::Truncated);
            }
            let [a, b] = self.input[end - 2..end] else {
                return Err(Error::Truncated);
            };
            let len = usize::from(u16::from_be_bytes([a, b]));
            self.take(
                Record::FIXED_FIELDS_LEN
                    .checked_add(len)
                    .ok_or(Error::Overflow)?,
            )?;
            Ok(())
        })();
        if result.is_err() {
            self.pos = start;
        }
        result
    }

    fn record_with_control<'a>(
        &mut self,
        now: AbsoluteTime,
        storage: &mut impl Storage<'i, 'a>,
    ) -> Result<(Record<'a>, u32), Error> {
        let start = self.pos;
        let result = (|| {
            let name = self.read_name(storage)?;
            let kind = Type(self.u16()?);
            let class = self.u16()?;
            let control = self.u32()?;
            let length = usize::from(self.u16()?);
            let data_end = self.pos.checked_add(length).ok_or(Error::Overflow)?;
            if data_end > self.end {
                return Err(Error::Truncated);
            }
            let old_end = self.end;
            self.end = data_end;
            let data = self.data_inner(kind, storage);
            self.end = old_end;
            let data = data?;
            if self.pos != data_end {
                return Err(Error::Malformed);
            }
            let record = Record {
                name,
                kind,
                class,
                expiration: ttl_expiration(control, now),
                data,
            };
            Ok((record, control))
        })();
        if result.is_err() {
            self.pos = start;
        }
        result
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Four16-bit DNS section counts.
pub struct Counts {
    /// Counted query entries.
    pub queries: u16,
    /// Counted answer entries.
    pub answers: u16,
    /// Counted authority records.
    pub authority: u16,
    /// Counted additional records.
    pub additional: u16,
}
impl Counts {
    /// No emitted objects in any section.
    pub const ZERO: Self = Self {
        queries: 0,
        answers: 0,
        authority: 0,
        additional: 0,
    };

    pub(crate) fn validate_slots(self, queries: usize, records: usize) -> Result<(), Error> {
        Sections::from_counts(self)?.validate_slots(queries, records)
    }
}

#[derive(Clone, Copy)]
struct Sections {
    queries: usize,
    answers: usize,
    authority: usize,
    records: usize,
}

impl Sections {
    fn from_counts(counts: Counts) -> Result<Self, Error> {
        let answers = usize::from(counts.answers);
        let authority = usize::from(counts.authority);
        let records = answers
            .checked_add(authority)
            .and_then(|n| n.checked_add(usize::from(counts.additional)))
            .ok_or(Error::Overflow)?;
        Ok(Self {
            queries: usize::from(counts.queries),
            answers,
            authority,
            records,
        })
    }

    fn validate_wire_len(self, input_len: usize) -> Result<(), Error> {
        // Every object needs at least a one-octet root name and fixed fields.
        let minimum = self
            .queries
            .checked_mul(Query::MIN_ENCODED_LEN)
            .and_then(|n| {
                self.records
                    .checked_mul(Record::MIN_ENCODED_LEN)
                    .and_then(|r| n.checked_add(r))
            })
            .and_then(|n| n.checked_add(HEADER_LEN))
            .ok_or(Error::Overflow)?;
        if minimum > input_len {
            return Err(Error::Truncated);
        }
        Ok(())
    }

    fn validate_slots(self, queries: usize, records: usize) -> Result<(), Error> {
        if self.queries > queries || self.records > records {
            return Err(Error::Capacity);
        }
        Ok(())
    }
}

struct PacketInput<'a> {
    reader: Reader<'a>,
    header: Header,
    sections: Sections,
}

impl<'i> PacketInput<'i> {
    fn admit(input: &'i [u8], limits: Limits) -> Result<Self, Error> {
        let mut reader = Reader::new(input, limits)?;
        let header = Header::decode(reader.take(HEADER_LEN)?)?;
        let sections = Sections::from_counts(header.counts)?;
        // Reject structurally impossible counts before reporting an exhausted
        // policy or slot limit. More local storage cannot make these valid.
        sections.validate_wire_len(input.len())?;
        sections.validate_slots(limits.maximum_queries, limits.maximum_records)?;
        Ok(Self {
            reader,
            header,
            sections,
        })
    }

    fn parse<'s, 'a: 's>(
        &self,
        now: AbsoluteTime,
        storage: &mut impl Storage<'i, 'a>,
        queries: &'s mut [Query<'a>],
        records: &'s mut [Record<'a>],
        mut edns: Option<&mut Observation<'a>>,
    ) -> Result<Packet<'s, 'a>, Error> {
        let mut rd = Reader { ..self.reader };
        let sections = self.sections;
        let mut queries_written = 0;
        let mut records_written = 0;
        let result = (|| {
            for slot in &mut queries[..sections.queries] {
                *slot = rd.read_query(storage)?;
                queries_written += 1;
            }
            for (index, slot) in records[..sections.records].iter_mut().enumerate() {
                let (record, control) = rd.record_with_control(now, storage)?;
                if let Some(edns) = edns.as_deref_mut()
                    && record.kind == Type::OPT
                {
                    edns.observe_opt(
                        index >= sections.answers + sections.authority,
                        record,
                        control,
                    );
                }
                *slot = record;
                records_written += 1;
            }
            storage.wire(&rd.input[rd.pos..])
        })();
        let trailing = match result {
            Ok(value) => value,
            Err(e) => {
                queries[..queries_written].fill(Query::EMPTY);
                records[..records_written].fill(Record::EMPTY);
                return Err(e);
            }
        };
        let (answers, tail) = records[..sections.records].split_at(sections.answers);
        let (authority, additional) = tail.split_at(sections.authority);
        Ok(Packet {
            id: self.header.id,
            flags: self.header.flags.bits(),
            queries: &queries[..sections.queries],
            answers,
            authority,
            additional,
            trailing,
            consumed: rd.pos,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Committed packet length, actual counts and truncation outcome.
pub struct PackReport {
    /// Number of packet bytes committed.
    pub written: usize,
    /// Uncompressed byte length required for all supplied objects.
    pub full_size: usize,
    /// Whether any supplied section prefix did not fit.
    pub truncated: bool,
    /// Actual fully emitted section counts.
    pub counts: Counts,
}
/// ID and flags are lossless wire values. Parsing retains any trailing bytes;
/// packing serializes only the counted objects, never an untrusted hidden tail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Borrowed caller-slot packet view with independent data-storage lifetime.
pub struct Packet<'s, 'a> {
    /// Opaque two-octet wire transaction identifier.
    pub id: [u8; 2],
    /// Lossless native DNS/CAA flag bits.
    pub flags: u16,
    /// Counted query entries.
    pub queries: &'s [Query<'a>],
    /// Counted answer entries.
    pub answers: &'s [Record<'a>],
    /// Counted authority records.
    pub authority: &'s [Record<'a>],
    /// Counted additional records.
    pub additional: &'s [Record<'a>],
    /// Copied uncounted trailing input bytes; encoding omits them.
    pub trailing: &'a [u8],
    /// Input position immediately after the final counted object.
    pub consumed: usize,
}

/// A decoded packet with EDNS control fields captured during the same parse.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParsedPacket<'s, 'a> {
    packet: Packet<'s, 'a>,
    edns: Observation<'a>,
}

impl<'s, 'a> ParsedPacket<'s, 'a> {
    /// The ordinary DNS packet view, including the wire record inventory.
    pub const fn packet(&self) -> &Packet<'s, 'a> {
        &self.packet
    }

    /// Return the single root-owned OPT in Additional. Duplicates, other
    /// owners or placement in a different section return `Error::Malformed`.
    /// The EDNS version and option contents remain for caller validation.
    pub const fn edns(&self) -> Result<Option<Opt<'a>>, Error> {
        self.edns.opt()
    }

    /// Response code including any upper bits from the original OPT.
    pub fn response_code(&self) -> Result<u16, Error> {
        let lower = u16::from(Flags::from_bits_preserve(self.packet.flags).return_code());
        let upper = self.edns()?.map_or(0, |opt| u16::from(opt.extended_rcode));
        Ok((upper << 4) | lower)
    }
}

impl<'s, 'a: 's> Packet<'s, 'a> {
    /// Construct the explicit caller-owned view/state without allocating.
    pub const fn new(
        id: [u8; 2],
        flags: u16,
        queries: &'s [Query<'a>],
        answers: &'s [Record<'a>],
        authority: &'s [Record<'a>],
        additional: &'s [Record<'a>],
    ) -> Self {
        Self {
            id,
            flags,
            queries,
            answers,
            authority,
            additional,
            trailing: &[],
            consumed: 0,
        }
    }
    /// Parse a bounded input into caller-owned storage; return no partial typed result.
    pub fn parse(
        input: &[u8],
        now: AbsoluteTime,
        a: &mut Arena<'a>,
        queries: &'s mut [Query<'a>],
        records: &'s mut [Record<'a>],
        limits: Limits,
    ) -> Result<Self, Error> {
        Self::parse_slots(input, now, a, queries, records, limits, None)
    }

    /// Decode a bounded view that borrows contiguous names, raw payloads and
    /// trailing bytes from the input. Fields assembled from multiple spans
    /// consume arena space.
    /// The view cannot outlive either source; use [`Self::parse`] for a result
    /// that is independent of the receive buffer.
    pub fn parse_borrowed(
        input: &'a [u8],
        now: AbsoluteTime,
        a: &mut Arena<'a>,
        queries: &'s mut [Query<'a>],
        records: &'s mut [Record<'a>],
        limits: Limits,
    ) -> Result<Self, Error> {
        Self::parse_slots(input, now, &mut Borrowed(a), queries, records, limits, None)
    }

    /// Decode the packet and preserve the raw EDNS control word without a
    /// second scan or additional storage. Invalid OPT placement is reported
    /// by [`ParsedPacket::edns`], independently of ordinary wire decoding.
    pub fn parse_with_edns(
        input: &[u8],
        now: AbsoluteTime,
        a: &mut Arena<'a>,
        queries: &'s mut [Query<'a>],
        records: &'s mut [Record<'a>],
        limits: Limits,
    ) -> Result<ParsedPacket<'s, 'a>, Error> {
        Self::parse_edns(input, now, a, queries, records, limits)
    }

    /// Borrow the packet as in [`Self::parse_borrowed`] and capture its original
    /// OPT control fields. Option bytes also borrow the input. The expanded
    /// limit counts all decompressed and assembled fields, even when a
    /// compressed name can borrow its bytes directly from the input.
    pub fn parse_borrowed_with_edns(
        input: &'a [u8],
        now: AbsoluteTime,
        a: &mut Arena<'a>,
        queries: &'s mut [Query<'a>],
        records: &'s mut [Record<'a>],
        limits: Limits,
        expanded_limit: usize,
    ) -> Result<ParsedPacket<'s, 'a>, Error> {
        let mut storage = ExpansionBudget::expanded_fields(Borrowed(a), expanded_limit);
        Self::parse_edns(input, now, &mut storage, queries, records, limits)
    }

    fn parse_edns<'i>(
        input: &'i [u8],
        now: AbsoluteTime,
        storage: &mut impl Storage<'i, 'a>,
        queries: &'s mut [Query<'a>],
        records: &'s mut [Record<'a>],
        limits: Limits,
    ) -> Result<ParsedPacket<'s, 'a>, Error> {
        let mut edns = Observation::Absent;
        let packet = Self::parse_slots(
            input,
            now,
            storage,
            queries,
            records,
            limits,
            Some(&mut edns),
        )?;
        Ok(ParsedPacket { packet, edns })
    }

    fn parse_slots<'i>(
        input: &'i [u8],
        now: AbsoluteTime,
        storage: &mut impl Storage<'i, 'a>,
        queries: &'s mut [Query<'a>],
        records: &'s mut [Record<'a>],
        limits: Limits,
        edns: Option<&mut Observation<'a>>,
    ) -> Result<Self, Error> {
        let packet = PacketInput::admit(input, limits)?;
        packet
            .sections
            .validate_slots(queries.len(), records.len())?;
        packet.parse(now, storage, queries, records, edns)
    }
    /// Check that every section count fits16 bits.
    pub fn counts(self) -> Result<Counts, Error> {
        Ok(Counts {
            queries: u16::try_from(self.queries.len()).map_err(|_| Error::TooLarge)?,
            answers: u16::try_from(self.answers.len()).map_err(|_| Error::TooLarge)?,
            authority: u16::try_from(self.authority.len()).map_err(|_| Error::TooLarge)?,
            additional: u16::try_from(self.additional.len()).map_err(|_| Error::TooLarge)?,
        })
    }
    /// Compute checked encoded byte length before any output mutation.
    pub fn encoded_len(self) -> Result<usize, Error> {
        self.counts()?;
        let mut size = HEADER_LEN;
        for q in self.queries {
            size = size.checked_add(q.encoded_len()).ok_or(Error::Overflow)?;
        }
        for section in [self.answers, self.authority, self.additional] {
            for r in section {
                size = size.checked_add(r.encoded_len()?).ok_or(Error::Overflow)?;
            }
        }
        Ok(size)
    }
    /// Full atomic output. Truncation is available only through explicit pack().
    /// Preflight and encode the complete value; errors preserve the complete output slice.
    pub fn encode(self, now: AbsoluteTime, out: &mut [u8]) -> Result<usize, Error> {
        let n = self.encoded_len()?;
        if n > u16::MAX as usize {
            return Err(Error::TooLarge);
        }
        if n > out.len() {
            return Err(Error::Capacity);
        }
        Ok(self.pack(now, out, n as u16)?.written)
    }

    pub(crate) const fn packed_flags(self, truncated: bool) -> u16 {
        let flags = Flags::from_bits_preserve(self.flags);
        flags
            .with_message_truncated(flags.message_truncated() || truncated)
            .bits()
    }

    /// Native section-prefix packing with corrected actual counts and TC. All
    /// object validation occurs before output changes, even for truncated objects.
    /// Validate all objects, then encode section prefixes with actual counts and explicit truncation status.
    pub fn pack(
        self,
        now: AbsoluteTime,
        out: &mut [u8],
        maximum: u16,
    ) -> Result<PackReport, Error> {
        let full_size = self.encoded_len()?;
        let cap = out.len().min(usize::from(maximum));
        if cap < HEADER_LEN {
            return Err(Error::Capacity);
        }
        let mut size = HEADER_LEN;
        let mut counts = Counts::ZERO;
        let mut truncated = false;
        for q in self.queries {
            let next = size.checked_add(q.encoded_len()).ok_or(Error::Overflow)?;
            if next > cap {
                truncated = true;
                break;
            }
            size = next;
            counts.queries += 1;
        }
        for (section, count) in [
            (self.answers, &mut counts.answers),
            (self.authority, &mut counts.authority),
            (self.additional, &mut counts.additional),
        ] {
            for r in section {
                let next = size.checked_add(r.encoded_len()?).ok_or(Error::Overflow)?;
                if next > cap {
                    truncated = true;
                    break;
                }
                size = next;
                *count += 1;
            }
        }
        let mut w = Write::new(out);
        w.bytes(&self.id);
        w.u16(self.packed_flags(truncated));
        for n in [
            counts.queries,
            counts.answers,
            counts.authority,
            counts.additional,
        ] {
            w.u16(n);
        }
        for q in &self.queries[..usize::from(counts.queries)] {
            q.write(&mut w);
        }
        for (section, count) in [
            (self.answers, counts.answers),
            (self.authority, counts.authority),
            (self.additional, counts.additional),
        ] {
            for r in &section[..usize::from(count)] {
                r.write(now, &mut w)?;
            }
        }
        Ok(PackReport {
            written: w.pos,
            full_size,
            truncated,
            counts,
        })
    }
    /// Deep-copy every borrowed name/payload into independent caller arena storage.
    pub fn duplicate_into<'t, 'b: 't>(
        self,
        a: &mut Arena<'b>,
        queries: &'t mut [Query<'b>],
        records: &'t mut [Record<'b>],
    ) -> Result<Packet<'t, 'b>, Error> {
        let total = self
            .answers
            .len()
            .checked_add(self.authority.len())
            .and_then(|n| n.checked_add(self.additional.len()))
            .ok_or(Error::Overflow)?;
        if queries.len() < self.queries.len() || records.len() < total {
            return Err(Error::Capacity);
        }
        self.encoded_len()?;
        let mut needed = self.trailing.len();
        for q in self.queries {
            needed = needed
                .checked_add(q.name.wire_len())
                .ok_or(Error::Overflow)?;
        }
        for section in [self.answers, self.authority, self.additional] {
            for r in section {
                needed = needed
                    .checked_add(r.name.wire_len())
                    .and_then(|n| n.checked_add(r.data.copied_bytes().ok()?))
                    .ok_or(Error::Overflow)?;
            }
        }
        if needed > a.remaining() {
            return Err(Error::Capacity);
        }
        for (slot, q) in queries.iter_mut().zip(self.queries) {
            *slot = q.duplicate_into(a)?;
        }
        let mut pos = 0;
        for section in [self.answers, self.authority, self.additional] {
            for r in section {
                records[pos] = r.duplicate_into(a)?;
                pos += 1;
            }
        }
        let trailing = a.copy(self.trailing)?;
        let (answers, tail) = records[..total].split_at(self.answers.len());
        let (authority, additional) = tail.split_at(self.authority.len());
        Ok(Packet {
            id: self.id,
            flags: self.flags,
            queries: &queries[..self.queries.len()],
            answers,
            authority,
            additional,
            trailing,
            consumed: self.consumed,
        })
    }
}
