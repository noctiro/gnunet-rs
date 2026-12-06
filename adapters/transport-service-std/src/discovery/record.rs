//! Validate each observation once and resume HELLO ingestion at its retained byte cursor.
use super::{Candidates, Limits, Provenance};
use gnunet_eddsa::EddsaPublicKey;
use gnunet_hello::{AbsoluteTime, Address, NormalizedMessage, SignatureCoverage, WorkspaceError};
use gnunet_peerstore_client_host::{Observation, Record};
use gnunet_transport::PeerId;
use gnunet_types::Error;
use gnunet_wire::official::{
    Frame,
    peerstore::{HELLO_KEY, HELLO_SUBSYSTEM, TRANSPORT_URL_KEY, TRANSPORT_URL_SUBSYSTEM},
};
use std::{borrow::Cow, fmt, ops::Range};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum IngestError {
    CacheFull,
    Allocation,
    Rejected(Error),
}

impl From<Error> for IngestError {
    fn from(error: Error) -> Self {
        Self::Rejected(error)
    }
}

impl fmt::Display for IngestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CacheFull => f.write_str("discovery candidate cache is full"),
            Self::Allocation => f.write_str("cannot allocate discovery record storage"),
            Self::Rejected(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for IngestError {}

/// A native communicator address described by its two parts, without staging bytes.
#[derive(Clone, Copy)]
pub(super) struct NativeAddress<'a> {
    prefix: &'a [u8],
    body: &'a [u8],
}

impl<'a> NativeAddress<'a> {
    pub(super) fn from_bytes(bytes: &'a [u8], limit: usize) -> Result<Self, Error> {
        if bytes.len() > limit {
            return Err(Error::TooLarge);
        }
        let prefix = gnunet_hello::address_to_prefix(bytes)
            .filter(|prefix| !prefix.is_empty() && !bytes.contains(&0))
            .ok_or(Error::Malformed)?;
        Ok(Self {
            prefix,
            body: &bytes[prefix.len() + 1..],
        })
    }

    fn from_uri(address: Address<'a>) -> Self {
        Self {
            prefix: address.scheme(),
            body: address.body(),
        }
    }

    pub(super) fn len(self) -> usize {
        self.prefix.len() + 1 + self.body.len()
    }

    pub(super) fn matches(self, bytes: &[u8]) -> bool {
        bytes.len() == self.len()
            && &bytes[self.prefix.len() + 1..] == self.body
            && bytes[self.prefix.len()] == b'-'
            && &bytes[..self.prefix.len()] == self.prefix
    }

    pub(super) fn append_to(self, bytes: &mut Vec<u8>) {
        bytes.extend_from_slice(self.prefix);
        bytes.push(b'-');
        bytes.extend_from_slice(self.body);
    }
}

enum AddressBytes {
    Original(Range<usize>),
    Normalized(Vec<u8>),
}

impl AddressBytes {
    fn bytes<'a>(&'a self, original: &'a [u8]) -> Result<&'a [u8], Error> {
        match self {
            Self::Original(range) => original.get(range.clone()).ok_or(Error::Stale),
            Self::Normalized(bytes) => Ok(bytes),
        }
    }
}

struct HelloInput {
    bytes: AddressBytes,
    expires: u64,
    coverage: SignatureCoverage,
    cursor: usize,
    incomplete: bool,
}

impl HelloInput {
    fn prepare(
        observation: &Observation<'_>,
        peer: PeerId,
        limits: Limits,
        utc: u64,
    ) -> Result<Self, IngestError> {
        let record = checked(observation, peer, utc, HELLO_SUBSYSTEM, HELLO_KEY)?;
        if record.value.len() > limits.hello_bytes {
            return Err(Error::TooLarge.into());
        }
        // PEERSTORE values may contain extra bytes after the original HELLO frame.
        let (frame, _) = Frame::decode_prefix(record.value)?;
        let parsed = NormalizedMessage::from_frame(
            frame,
            Some(EddsaPublicKey::from_bytes(peer.0)),
            gnunet_hello::Limits {
                maximum_input_bytes: limits.hello_bytes,
                maximum_address_bytes: limits.hello_bytes,
                maximum_addresses: limits.hello_addresses,
            },
        )
        .map_err(|error| match error {
            WorkspaceError::Input(Error::Capacity) => Error::TooLarge.into(),
            WorkspaceError::Input(error) => IngestError::Rejected(error),
            WorkspaceError::Allocation => IngestError::Allocation,
        })?;
        let hello = parsed.hello();
        if hello.peer().as_bytes() != &peer.0 {
            return Err(Error::Authentication.into());
        }
        let coverage = hello
            .verify_at(limits.signature_profile, AbsoluteTime::from_micros(utc))?
            .coverage();
        let expires = record.expiry.min(hello.expiration().as_micros());
        let bytes = match parsed.into_address_bytes() {
            Cow::Borrowed(addresses) => {
                // RECORD values and canonical HELLO address bytes are suffixes of
                // their respective framed values. Keep offsets in the original RECORD.
                let end = observation.bytes().len() - record.value.len() + frame.encoded_len();
                AddressBytes::Original(end - addresses.len()..end)
            }
            Cow::Owned(addresses) => AddressBytes::Normalized(addresses),
        };
        Ok(Self {
            bytes,
            expires,
            coverage,
            cursor: 0,
            incomplete: false,
        })
    }
}

pub(super) struct Held<'id> {
    pub(super) observation: Observation<'id>,
    pub(super) blocked_reported: bool,
    hello: Option<HelloInput>,
}

impl<'id> Held<'id> {
    pub(super) fn new(observation: Observation<'id>) -> Self {
        Self {
            observation,
            blocked_reported: false,
            hello: None,
        }
    }

    pub(super) fn cursor(&self) -> usize {
        self.hello.as_ref().map_or(0, |input| input.cursor)
    }

    pub(super) fn incomplete(&self) -> bool {
        self.hello.as_ref().is_some_and(|input| input.incomplete)
    }

    pub(super) fn ingest_url(
        &self,
        peer: PeerId,
        limit: usize,
        utc: u64,
        cache: &mut Candidates<'id>,
    ) -> Result<(), IngestError> {
        let record = checked(
            &self.observation,
            peer,
            utc,
            TRANSPORT_URL_SUBSYSTEM,
            TRANSPORT_URL_KEY,
        )?;
        let bytes = record.value.strip_suffix(&[0]).ok_or(Error::Malformed)?;
        cache.insert(
            peer,
            NativeAddress::from_bytes(bytes, limit)?,
            utc,
            record.expiry,
            Provenance::Url {
                operation: self.observation.operation(),
                epoch: self.observation.epoch(),
            },
        )
    }

    pub(super) fn ingest_hello(
        &mut self,
        peer: PeerId,
        limits: Limits,
        utc: u64,
        cache: &mut Candidates<'id>,
    ) -> Result<bool, IngestError> {
        let input = match &mut self.hello {
            Some(input) => input,
            empty @ None => {
                empty.insert(HelloInput::prepare(&self.observation, peer, limits, utc)?)
            }
        };
        if input.expires <= utc {
            return Err(Error::Timeout.into());
        }
        let provenance = Provenance::Hello {
            operation: self.observation.operation(),
            epoch: self.observation.epoch(),
            coverage: input.coverage,
            phase: self.observation.phase(),
        };
        let bytes = input.bytes.bytes(self.observation.bytes())?;
        let remaining = bytes.get(input.cursor..).ok_or(Error::Stale)?;
        for packed in remaining
            .split_inclusive(|byte| *byte == 0)
            .take(limits.record_quantum.get())
        {
            let uri = packed.strip_suffix(&[0]).ok_or(Error::Stale)?;
            let address = NativeAddress::from_uri(Address::from_uri(uri)?);
            if address.len() > limits.address_bytes {
                input.incomplete = true;
            } else {
                cache.insert(peer, address, utc, input.expires, provenance)?;
            }
            // Capacity refusal keeps the cursor on the same original address.
            input.cursor += packed.len();
        }
        Ok(input.cursor == bytes.len())
    }
}

fn checked<'a>(
    observation: &'a Observation<'_>,
    peer: PeerId,
    utc: u64,
    subsystem: &[u8],
    key: &[u8],
) -> Result<Record<'a>, Error> {
    let record = observation.record()?.record;
    if record.peer != peer.0 {
        return Err(Error::Authentication);
    }
    if record.expiry <= utc {
        return Err(Error::Timeout);
    }
    if record.subsystem != Some(subsystem) || record.key != Some(key) {
        return Err(Error::Malformed);
    }
    Ok(record)
}
