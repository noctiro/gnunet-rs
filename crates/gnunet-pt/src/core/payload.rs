//! Packet storage and parser workspace owned by one translation or tunnel query.

use crate::{
    Error, exit,
    packet::{self, AddressRecord, Families, Replacement, RewriteBuffers},
};
use alloc::vec::Vec;
use gnunet_dns::{HEADER_LEN, Header, MAX_WIRE_NAME_LENGTH};
use gnunet_resources::try_reserve_bounded;
use gnunet_wire::official::HEADER_LEN as CADET_HEADER;

const RECORD_SCRATCH_BYTES: usize = gnunet_dns::Reader::BORROWED_RECORD_SCRATCH_BYTES;

fn vector<T>(n: usize) -> Result<Vec<T>, Error> {
    let mut result = Vec::new();
    result.try_reserve_exact(n).map_err(|_| Error::Capacity)?;
    Ok(result)
}

#[derive(Default)]
pub(super) struct Workspace {
    first: Vec<u8>,
    second: Vec<u8>,
}

impl Workspace {
    fn scratch(buffer: &mut Vec<u8>, bytes: usize) -> Result<&mut [u8], Error> {
        if buffer.len() < bytes {
            buffer
                .try_reserve_exact(bytes - buffer.len())
                .map_err(|_| Error::Capacity)?;
            buffer.resize(bytes, 0);
        }
        Ok(buffer)
    }

    pub(super) fn query(
        &mut self,
        dns: &[u8],
        answer_bytes: usize,
        remaining_bytes: usize,
        limits: gnunet_dns::Limits,
    ) -> Result<Query, Error> {
        packet::validate(
            dns,
            Self::scratch(&mut self.first, RECORD_SCRATCH_BYTES)?,
            limits,
        )?;
        let header = Header::decode(dns)?;
        if header.flags.query_or_response() {
            return Err(Error::Malformed);
        }
        if answer_bytes < HEADER_LEN {
            return Err(Error::TooLarge);
        }
        let capacity = (dns.len() + CADET_HEADER).max(answer_bytes);
        if capacity > remaining_bytes {
            return Err(Error::Capacity);
        }
        Self::scratch(&mut self.second, MAX_WIRE_NAME_LENGTH)?;
        Query::new(dns, header.id, answer_bytes, capacity)
    }

    pub(super) fn translation(
        &mut self,
        dns: &[u8],
        families: Families,
        answer_bytes: usize,
        remaining_bytes: usize,
        limits: gnunet_dns::Limits,
    ) -> Result<Option<Translation>, Error> {
        let scratch = Self::scratch(&mut self.first, RECORD_SCRATCH_BYTES)?;
        let mut plan = Vec::new();
        packet::collect_addresses(dns, families, scratch, limits, |record| {
            if plan.is_empty() {
                if dns.len() > answer_bytes {
                    return Err(Error::TooLarge);
                }
                if dns.len().checked_mul(2).ok_or(Error::Overflow)? > remaining_bytes {
                    return Err(Error::Capacity);
                }
            }
            try_reserve_bounded(&mut plan, limits.maximum_records, 1)?;
            plan.push(record);
            Ok(())
        })?;
        if plan.is_empty() {
            return Ok(None);
        }
        Self::scratch(&mut self.second, RECORD_SCRATCH_BYTES)?;
        let mut original = vector(dns.len())?;
        original.extend_from_slice(dns);
        let mut output = vector(dns.len())?;
        output.resize(dns.len(), 0);
        let replacements = vector(plan.len())?;
        Ok(Some(Translation {
            original,
            output,
            plan,
            replacements,
        }))
    }
}

pub(super) struct Query {
    frame: Vec<u8>,
    original_id: [u8; 2],
    answer_bytes: usize,
    pub(super) attempts: u32,
}

impl Query {
    fn new(
        dns: &[u8],
        original_id: [u8; 2],
        answer_bytes: usize,
        capacity: usize,
    ) -> Result<Self, Error> {
        let mut frame = vector(capacity)?;
        frame.resize(dns.len() + CADET_HEADER, 0);
        exit::encode_query(dns, &mut frame)?;
        Ok(Self {
            frame,
            original_id,
            answer_bytes,
            attempts: 0,
        })
    }

    pub(super) fn capacity(&self) -> usize {
        self.frame.capacity()
    }

    pub(super) fn frame(&self) -> &[u8] {
        &self.frame
    }

    pub(super) fn set_wire_id(&mut self, wire_id: u16) {
        self.frame[CADET_HEADER..CADET_HEADER + 2].copy_from_slice(&wire_id.to_be_bytes());
    }

    pub(super) fn response(
        &mut self,
        dns: &[u8],
        wire_id: u16,
        workspace: &mut Workspace,
        limits: gnunet_dns::Limits,
    ) -> Result<Decision, Error> {
        // Compression in the original question may reference its header. Compare
        // against the original DNS bytes even though only the wire frame is stored.
        self.frame[CADET_HEADER..CADET_HEADER + 2].copy_from_slice(&self.original_id);
        let same = packet::validate_response(
            &self.frame[CADET_HEADER..],
            dns,
            &mut workspace.second,
            &mut workspace.first,
            limits,
        );
        self.set_wire_id(wire_id);
        if !same? {
            return Err(Error::Authentication);
        }
        if dns.len() > self.answer_bytes {
            return Ok(Decision::Drop);
        }
        if dns.len() > self.frame.capacity() {
            return Err(Error::Conflict);
        }
        let mut bytes = core::mem::take(&mut self.frame);
        bytes.clear();
        bytes.extend_from_slice(dns);
        bytes[..2].copy_from_slice(&self.original_id);
        Ok(Decision::Answer(bytes))
    }
}

pub(super) struct Translation {
    original: Vec<u8>,
    output: Vec<u8>,
    plan: Vec<AddressRecord>,
    replacements: Vec<Replacement>,
}

impl Translation {
    pub(super) fn capacity(&self) -> Result<usize, Error> {
        self.original
            .capacity()
            .checked_add(self.output.capacity())
            .ok_or(Error::Overflow)
    }

    pub(super) fn destination(&self) -> Result<packet::Address, Error> {
        self.plan
            .get(self.replacements.len())
            .map(|r| r.address())
            .ok_or(Error::Conflict)
    }

    pub(super) fn replace(&mut self, replacement: Replacement) -> bool {
        self.replacements.push(replacement);
        self.replacements.len() == self.plan.len()
    }

    pub(super) fn rewrite(
        mut self,
        now: u64,
        workspace: &mut Workspace,
        limits: gnunet_dns::Limits,
    ) -> Decision {
        if packet::rewrite_uncached(
            &self.original,
            &self.plan,
            &self.replacements,
            now,
            RewriteBuffers {
                output: &mut self.output,
                original: &mut workspace.first,
                transformed: &mut workspace.second,
            },
            limits,
        )
        .is_ok()
        {
            Decision::Answer(self.output)
        } else {
            Decision::Drop
        }
    }
}

pub(super) enum Decision {
    Answer(Vec<u8>),
    Drop,
    Forward,
}

impl Decision {
    pub(super) fn wire(&self) -> gnunet_wire::official::dns::Decision<'_> {
        match self {
            Self::Answer(bytes) => gnunet_wire::official::dns::Decision::Answer(bytes),
            Self::Drop => gnunet_wire::official::dns::Decision::Drop,
            Self::Forward => gnunet_wire::official::dns::Decision::Forward,
        }
    }
}
