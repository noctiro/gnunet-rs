//! Standard DNS question validation and bounded projection of real GNS results.
//! No DNS callback, resolver, clock, socket or worker is owned by this module.
use crate::{Failure, Record};
use gnunet_dns::{
    AbsoluteTime, Arena, Flags, Header, Idna, MAX_NATIVE_NAME_BYTES, MAX_WIRE_NAME_LENGTH, Name,
    Opt, Packet, Query, RData, Reader, Record as DnsRecord, Type, class,
};
use gnunet_gnsrecord::RecordFlags;
use gnunet_types::Error as Fault;

#[cfg(test)]
mod tests;

const CLASSIC_UDP: usize = 512;
const TXT_STRING_BYTES: usize = u8::MAX as usize;

#[derive(Clone, Copy, Debug)]
pub(super) struct Limits {
    pub(super) packet_bytes: usize,
    pub(super) records: usize,
    /// Aggregate projectable source RDATA, including TXT length prefixes.
    pub(super) record_bytes: usize,
    pub(super) arena_bytes: usize,
    /// Aggregate low-level RDATA Reader byte/label/pointer work.
    pub(super) work: usize,
}
impl Limits {
    pub(super) fn validate(self) -> Result<(), Fault> {
        if !(CLASSIC_UDP..=usize::from(u16::MAX)).contains(&self.packet_bytes)
            || !(1..=usize::from(u16::MAX)).contains(&self.records)
            || self.record_bytes == 0
            || self.arena_bytes < gnunet_dns::MAX_WIRE_NAME_LENGTH
            || self.work == 0
        {
            return Err(Fault::InvalidInput);
        }
        // Validate all later capacity arithmetic before any allocation.
        self.record_bytes
            .checked_add(self.records)
            .ok_or(Fault::Overflow)?;
        Ok(())
    }
    fn dns(self, packet_bytes: usize, work: usize) -> gnunet_dns::Limits {
        gnunet_dns::Limits {
            maximum_packet_bytes: packet_bytes,
            maximum_queries: 1,
            maximum_records: self.records,
            maximum_compression_hops: gnunet_dns::MAX_COMPRESSION_HOPS,
            maximum_work: work,
            maximum_text_input_bytes: MAX_NATIVE_NAME_BYTES,
        }
    }
}
fn bytes(size: usize) -> Result<Vec<u8>, Fault> {
    let mut result = Vec::new();
    result
        .try_reserve_exact(size)
        .map_err(|_| Fault::Capacity)?;
    result.resize(size, 0);
    Ok(result)
}
fn copy(input: &[u8]) -> Result<Vec<u8>, Fault> {
    let mut result = Vec::new();
    result
        .try_reserve_exact(input.len())
        .map_err(|_| Fault::Capacity)?;
    result.extend_from_slice(input);
    Ok(result)
}
#[derive(Clone, Copy)]
struct Edns {
    dnssec_ok: bool,
}

/// An owned expanded original question. Compression offsets are not copied into
/// a reply whose other sections differ; original label bytes/case/type/class
/// remain unchanged. Native Unicode text is only the GNS lookup selector.
pub(super) struct Question {
    id: [u8; 2],
    flags: u16,
    wire: Vec<u8>,
    kind: u16,
    udp: usize,
    edns: Option<Edns>,
}
impl Question {
    /// Other query profiles and malformed packets are returned to the caller,
    /// which must Forward the original DNS callback rather than inventing a GNS
    /// lookup. Only ordinary IN QUERY with optional one well-formed EDNS0 OPT is
    /// intercepted; TSIG, transfers and other additional records remain external.
    pub(super) fn parse<'a>(
        raw: &[u8],
        limits: Limits,
        idna: &impl Idna,
        native_work: &'a mut [u8; MAX_NATIVE_NAME_BYTES],
    ) -> Result<(Self, &'a str), Fault> {
        limits.validate()?;
        let header = Header::decode(raw)?;
        let count = header.counts;
        // AD in a request is a capability indication, not an authentication
        // receipt. It is accepted here but never copied into the response AD.
        if header.flags.bits() & !0x0130 != 0
            || count.queries != 1
            || count.answers != 0
            || count.authority != 0
            || count.additional > 1
        {
            return Err(Fault::Unsupported);
        }
        if raw.len() > limits.packet_bytes {
            return Err(Fault::Capacity);
        }
        // The question and OPT owner are the only names in an accepted query.
        let mut storage = [0; 2 * MAX_WIRE_NAME_LENGTH];
        let extent = storage.len().min(limits.arena_bytes);
        let mut arena = Arena::new(&mut storage[..extent]);
        let mut queries = [Query::EMPTY];
        let mut records = [DnsRecord::EMPTY];
        let parsed = Packet::parse_borrowed_with_edns(
            raw,
            AbsoluteTime::UNIX_EPOCH,
            &mut arena,
            &mut queries,
            &mut records,
            limits.dns(limits.packet_bytes, limits.work),
            extent,
        )?;
        let packet = parsed.packet();
        if packet.consumed != raw.len() || !packet.trailing.is_empty() {
            return Err(Fault::Malformed);
        }
        let query = *packet.queries.first().ok_or(Fault::Malformed)?;
        if query.class != class::INTERNET || !ordinary_type(query.kind.0) {
            return Err(Fault::Unsupported);
        }
        // A literal dot/NUL within one opaque DNS label cannot be flattened into
        // a GNS dot-separated name without changing label boundaries.
        if query
            .name
            .labels()
            .any(|label| label.contains(&b'.') || label.contains(&0))
        {
            return Err(Fault::Unsupported);
        }
        let (udp, edns) = if let Some(opt) = parsed.edns()? {
            // Queries have no extended error code. A nonzero EDNS version is
            // left to the original DNS owner, not silently answered as EDNS0.
            if opt.extended_rcode != 0 || opt.version != 0 {
                return Err(Fault::Unsupported);
            }
            options_valid(opt.options)?;
            (
                usize::from(opt.udp_payload_size).max(CLASSIC_UDP),
                Some(Edns {
                    dnssec_ok: opt.dnssec_ok(),
                }),
            )
        } else if packet.additional.is_empty() {
            (CLASSIC_UDP, None)
        } else {
            return Err(Fault::Unsupported);
        };
        let wire = copy(query.name.wire())?;
        // Drop native compression provenance when converting the expanded name;
        // only its actual original labels, not a C text-buffer bound, matter.
        let name = Name::from_wire(&wire)?;
        let native = name.native_text_in(idna, &mut native_work[..name.native_text_bound()])?;
        let native = std::str::from_utf8(native).map_err(|_| Fault::Malformed)?;
        if native.is_empty() || native.as_bytes().contains(&0) {
            return Err(Fault::Unsupported);
        }
        Ok((
            Self {
                id: header.id,
                flags: header.flags.bits(),
                wire,
                kind: query.kind.0,
                udp: udp.min(limits.packet_bytes),
                edns,
            },
            native,
        ))
    }
    pub(super) fn kind(&self) -> u16 {
        self.kind
    }

    pub(super) fn reply(
        &self,
        outcome: &Result<Vec<Record>, Failure>,
        now: u64,
        limits: Limits,
    ) -> Result<Reply, Fault> {
        limits.validate()?;
        if now == u64::MAX {
            return Err(Fault::InvalidInput);
        }
        let rcode = match outcome {
            Ok(_) => 0,
            Err(Failure::NotFound | Failure::Revoked) => 3,
            Err(_) => 2,
        };
        let allow_security = self.edns.is_some_and(|edns| edns.dnssec_ok);
        let records = outcome.as_ref().map(Vec::as_slice).unwrap_or(&[]);
        if records.len() > limits.records {
            return Err(Fault::Capacity);
        }
        let capacity = reply_capacity(records, self.kind, now, allow_security, limits)?;
        let mut storage = bytes(capacity.arena_bytes)?;
        let mut arena = Arena::new(&mut storage);
        let owner = Name::from_wire(&self.wire)?;
        let query = [Query {
            name: owner,
            kind: Type(self.kind),
            class: class::INTERNET,
        }];
        let mut answers = Vec::new();
        let mut additional = Vec::new();
        let mut omitted = 0;
        let mut work = limits.work;
        if !records.is_empty() {
            answers
                .try_reserve_exact(capacity.answers)
                .map_err(|_| Fault::Capacity)?;
            additional
                .try_reserve_exact(capacity.additional)
                .map_err(|_| Fault::Capacity)?;
            for record in records {
                let Some(projection) = Projection::new(record, self.kind, now, allow_security)?
                else {
                    omitted += 1;
                    continue;
                };
                let kind = projection.kind;
                let data = match projection.data(&mut arena, limits, &mut work) {
                    Ok(data) => data,
                    Err(
                        Fault::Malformed
                        | Fault::Truncated
                        | Fault::InvalidInput
                        | Fault::Unsupported
                        | Fault::TooLarge,
                    ) => {
                        omitted += 1;
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                // DNS TTL is an unsigned interval bounded to31 bits (RFC2181 section8).
                // Clamp rather than letting the native u32 narrowing wrap a
                // very long GNS/never lifetime into an unrelated TTL.
                let ttl = ((record.expiration_time - now) / 1_000_000).min(i32::MAX as u64);
                let expiration = now
                    .checked_add(ttl * 1_000_000)
                    .filter(|n| *n != u64::MAX)
                    .ok_or(Fault::Overflow)?;
                let projected = DnsRecord {
                    name: owner,
                    kind,
                    class: class::INTERNET,
                    expiration: AbsoluteTime::from_micros(expiration),
                    data,
                };
                projected.encoded_len()?;
                if projection.answers(self.kind) {
                    answers.push(projected);
                } else {
                    additional.push(projected);
                }
            }
        }
        let maximum = self.udp.min(limits.packet_bytes);
        let reserved = if self.edns.is_some() {
            Opt::HEADER_LEN
        } else {
            0
        };
        let business = maximum.checked_sub(reserved).ok_or(Fault::Capacity)?;
        let base = gnunet_dns::HEADER_LEN
            .checked_add(query[0].encoded_len())
            .ok_or(Fault::Overflow)?;
        let mut remaining = business.checked_sub(base).ok_or(Fault::Capacity)?;
        let mut truncated = false;
        fit_sets(
            &mut answers,
            &mut remaining,
            true,
            &mut truncated,
            &mut omitted,
        )?;
        fit_sets(
            &mut additional,
            &mut remaining,
            false,
            &mut truncated,
            &mut omitted,
        )?;
        let flags = Flags::default()
            .with_query_or_response(true)
            .with_authoritative_answer(true)
            .with_recursion_desired(self.flags & 0x0100 != 0)
            .with_checking_disabled(self.flags & 0x0010 != 0)
            .with_message_truncated(truncated)
            .with_return_code(rcode)?;
        let packet = Packet::new(self.id, flags.bits(), &query, &answers, &[], &additional);
        let full_size = packet.encoded_len()?;
        if full_size > business {
            return Err(Fault::Overflow);
        }
        let output_extent = full_size.checked_add(reserved).ok_or(Fault::Overflow)?;
        let mut bytes = bytes(output_extent)?;
        let report = packet.pack(
            AbsoluteTime::from_micros(now),
            &mut bytes,
            u16::try_from(business).map_err(|_| Fault::TooLarge)?,
        )?;
        if report.truncated || report.counts.queries != 1 {
            return Err(Fault::Capacity);
        }
        let emitted = usize::from(report.counts.answers) + usize::from(report.counts.additional);
        omitted += answers.len() + additional.len() - emitted;
        let mut written = report.written;
        if let Some(edns) = self.edns {
            // RFC6891 requires response OPT whenever the accepted query had one.
            // Reserve space before packing. Unknown input options are not echoed.
            let opt = Opt {
                udp_payload_size: u16::try_from(limits.packet_bytes)
                    .map_err(|_| Fault::TooLarge)?,
                extended_rcode: 0,
                version: 0,
                flags: if edns.dnssec_ok { Opt::DNSSEC_OK } else { 0 },
                options: &[],
            };
            written += opt.encode(&mut bytes[written..])?;
            let additional = report
                .counts
                .additional
                .checked_add(1)
                .ok_or(Fault::Overflow)?;
            Header {
                id: self.id,
                flags,
                counts: gnunet_dns::Counts {
                    additional,
                    ..report.counts
                },
            }
            .encode(&mut bytes)?;
        }
        bytes.truncate(written);
        Ok(Reply {
            bytes,
            truncated,
            omitted,
            rcode,
        })
    }
}
/// Only ordinary data questions. Protocol meta-RRs/transfer/mail pseudo-types
/// are returned to the native DNS owner; ALL255 is a valid ordinary question.
fn ordinary_type(kind: u16) -> bool {
    kind != 0 && kind != Type::OPT.0 && !(249..=254).contains(&kind)
}

fn eligible(record: &Record, question: u16, now: u64, allow_security: bool) -> Option<u16> {
    let kind = u16::try_from(record.record_type.value()).ok()?;
    if !ordinary_type(kind)
        || kind == 255
        || record.flags.contains(RecordFlags::RELATIVE_EXPIRATION)
        || record.expiration_time < now
    {
        return None;
    }
    // RFC3225 section3 / RFC4035 section3.2.1: an explicit type/ANY question
    // remains answerable without DO, but unrequested authenticating DNSSEC
    // material is not automatically added. This supplies no validation receipt.
    if !allow_security
        && question != 255
        && question != kind
        && matches!(kind, 24 | 25 | 30 | 43 | 46 | 47 | 48 | 50 | 51)
    {
        return None;
    }
    Some(kind)
}
#[derive(Default)]
struct ReplyCapacity {
    arena_bytes: usize,
    answers: usize,
    additional: usize,
}

fn reply_capacity(
    records: &[Record],
    question: u16,
    now: u64,
    allow_security: bool,
    limits: Limits,
) -> Result<ReplyCapacity, Fault> {
    let mut capacity = ReplyCapacity::default();
    let mut payload = 0usize;
    for record in records {
        let Some(projection) = Projection::new(record, question, now, allow_security)? else {
            continue;
        };
        payload = payload
            .checked_add(usize::from(projection.wire_bytes))
            .ok_or(Fault::Overflow)?;
        if payload > limits.record_bytes {
            return Err(Fault::Capacity);
        }
        // Reader copies only one expanded name for host/MX/SRV, two for SOA;
        // CERT/URI/raw payload copies cannot exceed their original value size.
        let copied = if projection.kind == Type::SOA {
            2 * MAX_WIRE_NAME_LENGTH
        } else if projection.kind.is_hostname() || matches!(projection.kind, Type::MX | Type::SRV) {
            MAX_WIRE_NAME_LENGTH
        } else {
            usize::from(projection.wire_bytes)
        };
        capacity.arena_bytes = capacity
            .arena_bytes
            .checked_add(copied)
            .ok_or(Fault::Overflow)?;
        if projection.answers(question) {
            capacity.answers += 1;
        } else {
            capacity.additional += 1;
        }
    }
    capacity.arena_bytes = capacity.arena_bytes.min(limits.arena_bytes);
    Ok(capacity)
}
#[derive(Clone, Copy)]
struct Set {
    kind: u16,
    size: usize,
    count: usize,
    expires: u64,
    keep: bool,
}
fn fit_sets(
    records: &mut Vec<DnsRecord<'_>>,
    remaining: &mut usize,
    required: bool,
    truncated: &mut bool,
    omitted: &mut usize,
) -> Result<(), Fault> {
    let mut sets: Vec<Set> = Vec::new();
    sets.try_reserve_exact(records.len())
        .map_err(|_| Fault::Capacity)?;
    for record in records.iter() {
        sets.push(Set {
            kind: record.kind.0,
            size: record.encoded_len()?,
            count: 1,
            expires: record.expiration.as_micros(),
            keep: false,
        });
    }
    sets.sort_unstable_by_key(|set| set.kind);
    let mut used = 0;
    for at in 0..sets.len() {
        let next = sets[at];
        if used != 0 && sets[used - 1].kind == next.kind {
            let set = &mut sets[used - 1];
            set.size = set.size.checked_add(next.size).ok_or(Fault::Overflow)?;
            set.count = set.count.checked_add(next.count).ok_or(Fault::Overflow)?;
            set.expires = set.expires.min(next.expires);
        } else {
            sets[used] = next;
            used += 1;
        }
    }
    sets.truncate(used);
    // Same owner/class throughout. RFC2181 sections5.1/5.2/9 require common
    // minimum TTL and whole optional RRSets. Optional additional omission alone
    // does not set TC; missing required answer sets do. Original row order stays.
    for set in &mut sets {
        set.keep = set.size <= *remaining;
        if set.keep {
            *remaining -= set.size;
        } else {
            *omitted = omitted.checked_add(set.count).ok_or(Fault::Overflow)?;
            *truncated |= required;
        }
    }
    for record in records.iter_mut() {
        let index = sets
            .binary_search_by_key(&record.kind.0, |set| set.kind)
            .map_err(|_| Fault::Stale)?;
        record.expiration = AbsoluteTime::from_micros(sets[index].expires);
    }
    records.retain(|record| {
        sets.binary_search_by_key(&record.kind.0, |set| set.kind)
            .is_ok_and(|i| sets[i].keep)
    });
    Ok(())
}
fn options_valid(mut bytes: &[u8]) -> Result<(), Fault> {
    while !bytes.is_empty() {
        let head = bytes.get(..4).ok_or(Fault::Truncated)?;
        let size = usize::from(u16::from_be_bytes([head[2], head[3]]));
        bytes = bytes
            .get(4..)
            .and_then(|tail| tail.get(size..))
            .ok_or(Fault::Truncated)?;
    }
    Ok(())
}
struct Projection<'r> {
    kind: Type,
    input: &'r [u8],
    wire_bytes: u16,
}

impl<'r> Projection<'r> {
    fn new(
        record: &'r Record,
        question: u16,
        now: u64,
        allow_security: bool,
    ) -> Result<Option<Self>, Fault> {
        let Some(kind) = eligible(record, question, now, allow_security).map(Type) else {
            return Ok(None);
        };
        let input = &record.data;
        let mut size = input.len();
        if kind == Type::TXT {
            let prefixes = size.div_ceil(TXT_STRING_BYTES).max(1);
            size = size.checked_add(prefixes).ok_or(Fault::Overflow)?;
        }
        Ok(u16::try_from(size).ok().map(|wire_bytes| Self {
            kind,
            input,
            wire_bytes,
        }))
    }

    fn answers(&self, question: u16) -> bool {
        question == Type::ALL.0 || question == self.kind.0
    }

    fn data<'a>(
        &self,
        arena: &mut Arena<'a>,
        limits: Limits,
        work: &mut usize,
    ) -> Result<RData<'a>, Fault> {
        let Self {
            kind,
            input,
            wire_bytes,
        } = *self;
        if (kind == Type::A && input.len() != 4) || (kind == Type::AAAA && input.len() != 16) {
            return Err(Fault::Malformed);
        }
        if kind == Type::TXT {
            // RFC 1035 §3.3.14: represent concatenated GNS text as one or more
            // length-prefixed character strings, including one for empty text.
            let size = usize::from(wire_bytes);
            *work = work.checked_sub(size).ok_or(Fault::Capacity)?;
            let txt = arena.allocate(size)?;
            if input.is_empty() {
                txt[0] = 0;
            } else {
                for (out, part) in txt
                    .chunks_mut(TXT_STRING_BYTES + 1)
                    .zip(input.chunks(TXT_STRING_BYTES))
                {
                    out[0] = part.len() as u8;
                    out[1..].copy_from_slice(part);
                }
            }
            return Ok(RData::Raw(txt));
        }
        let mut reader = Reader::new(input, limits.dns(usize::from(u16::MAX), *work))?;
        let data = reader.data(kind, arena);
        *work = reader.remaining_work();
        let data = data?;
        if reader.position() != input.len() {
            return Err(Fault::Malformed);
        }
        Ok(data)
    }
}

pub(super) struct Reply {
    pub(super) bytes: Vec<u8>,
    pub(super) truncated: bool,
    pub(super) omitted: usize,
    pub(super) rcode: u8,
}
