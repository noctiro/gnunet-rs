//! Shared authoritative normalization and block-expiration policy.

use gnunet_crypto::gns::{EdkeySecret, PkeySecret};
use gnunet_gnscrypto::{Label, ZoneSecret};
use gnunet_gnsrecord::{RecordData, RecordFlags, RecordSet, RecordType};
use gnunet_identity::{KeyType, SecretKeyView};
use gnunet_namestore::{Filter, MAX_LABEL_BYTES, normalize_records};
use gnunet_types::Error;
use zeroize::Zeroizing;

/// Wall times owned by one original NAMESTORE stream and its admitted reply.
/// The host still owns monotonic stream and reply deadlines.
#[derive(Clone, Copy, Debug)]
pub struct StreamObservation {
    opened_at: u64,
    received_at: u64,
    reply_deadline: u64,
}

impl StreamObservation {
    /// Bind receipt and its finite replacement budget to the original stream.
    pub fn new(opened_at: u64, received_at: u64, reply_deadline: u64) -> Result<Self, Error> {
        if reply_deadline <= received_at || reply_deadline == u64::MAX {
            return Err(Error::Deadline);
        }
        Ok(Self {
            opened_at,
            received_at,
            reply_deadline,
        })
    }

    fn withdrawal_deadline(self, expiry: u64, records: &[RecordData<'_>]) -> Option<u64> {
        if expiry == 0 || expiry < self.opened_at || expiry > self.received_at {
            return None;
        }
        // Only an explicit absolute maintenance marker can outlive the
        // source expiration. A nickname supplied alongside it carries
        // no authority, and a stale reply with ordinary records stays stale.
        let mut marker = false;
        for record in records {
            match record.record_type {
                RecordType::TOMBSTONE
                    if record.flags == RecordFlags::PRIVATE.union(RecordFlags::MAINTENANCE)
                        && record.data.is_empty()
                        && record.expiration_time == expiry =>
                {
                    marker = true;
                }
                RecordType::NICK if record.flags.contains(RecordFlags::SUPPLEMENTAL) => {}
                _ => return None,
            }
        }
        marker.then_some(self.reply_deadline)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Observation {
    At(u64),
    Stream(StreamObservation),
}

impl Observation {
    pub(crate) const fn received_at(self) -> u64 {
        match self {
            Self::At(now) => now,
            Self::Stream(stream) => stream.received_at,
        }
    }

    fn withdrawal_deadline(self, expiry: u64, records: &[RecordData<'_>]) -> Result<u64, Error> {
        match self {
            Self::At(_) => Err(Error::Deadline),
            Self::Stream(stream) => stream
                .withdrawal_deadline(expiry, records)
                .ok_or(Error::Deadline),
        }
    }
}

/// Finite per-label preparation limits.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Count bound, capped by the official record codec.
    pub records: usize,
    /// Canonical label bytes, excluding terminating NUL.
    pub label_bytes: usize,
    /// Padded plaintext byte bound per public or local block.
    pub plaintext_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            records: gnunet_gnscrypto::MAX_RECORDS,
            label_bytes: MAX_LABEL_BYTES,
            plaintext_bytes: gnunet_gnsrecord::MAX_BLOCK_SIZE,
        }
    }
}

/// Original authoritative record set and its full-set source expiration.
pub struct Input<'a> {
    /// Original private authority.
    pub zone: SecretKeyView<'a>,
    /// Original canonical label, without NUL.
    pub label: &'a [u8],
    /// Exact count-validated original record serialization.
    pub records: RecordSet<'a>,
    /// Actual local source expiration, including the tombstone floor.
    pub source_expiry: u64,
}

/// Selected destinations for one original preparation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Destinations {
    /// Prepare and seal only an existing public projection.
    PublicOnly,
    /// Refresh only the complete authoritative local NAMECACHE view.
    LocalOnly,
    /// Also prepare the complete authoritative local NAMECACHE view.
    PublicAndLocal,
}

impl Destinations {
    pub(crate) const fn public(self) -> bool {
        !matches!(self, Self::LocalOnly)
    }

    pub(crate) const fn local(self) -> bool {
        !matches!(self, Self::PublicOnly)
    }
}

pub(crate) const EMPTY_RECORD: RecordData<'static> = RecordData {
    expiration_time: 0,
    record_type: RecordType::ANY,
    flags: RecordFlags::NONE,
    data: &[],
};

pub(crate) fn validate_input(input: &Input<'_>, limits: Limits, now: u64) -> Result<(), Error> {
    if limits.records == 0
        || limits.records > gnunet_gnscrypto::MAX_RECORDS
        || limits.label_bytes > MAX_LABEL_BYTES
        || limits.plaintext_bytes > gnunet_gnsrecord::MAX_BLOCK_SIZE
    {
        return Err(Error::InvalidInput);
    }
    if now == u64::MAX {
        return Err(Error::TimeUncertain);
    }
    if input.records.len() > limits.records
        || input.label.len() > limits.label_bytes
        || input.label.contains(&0)
        || input.label.contains(&b'.')
    {
        return Err(Error::Capacity);
    }
    Ok(())
}

pub(crate) fn canonical_label<'a>(
    input: &[u8],
    scalars: &mut [char],
    output: &'a mut [u8],
) -> Result<Label<'a>, Error> {
    let text = core::str::from_utf8(input).map_err(|_| Error::Malformed)?;
    let label = Label::normalize(text, scalars, output)?;
    if label.as_str().as_bytes() != input {
        return Err(Error::Malformed);
    }
    Ok(label)
}

pub(crate) fn secret(key: SecretKeyView<'_>) -> Result<ZoneSecret, Error> {
    let mut raw = Zeroizing::new([0; 32]);
    raw.copy_from_slice(&key.expose_serialized()[4..]);
    match key.key_type() {
        KeyType::Ecdsa => Ok(ZoneSecret::Pkey(PkeySecret::from_bytes(*raw)?)),
        KeyType::Eddsa => Ok(ZoneSecret::Edkey(EdkeySecret::from_seed(*raw))),
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Lane {
    Public,
    Local,
}

pub(crate) struct Projection<'records, 'data> {
    pub records: &'records [RecordData<'data>],
    pub expiration: u64,
    pub minimum_relative: Option<u64>,
    pub private: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct Lifetime {
    pub expiration: u64,
    pub minimum_relative: Option<u64>,
}

pub(crate) struct Source<'records, 'data> {
    original: &'records [RecordData<'data>],
    label: &'data [u8],
    local: Option<Lifetime>,
    has_private: bool,
    now: u64,
    destinations: Destinations,
}

impl<'records, 'data> Source<'records, 'data> {
    pub(crate) fn read(
        input: &Input<'data>,
        observation: Observation,
        destinations: Destinations,
        records: &'records mut [RecordData<'data>],
    ) -> Result<Option<Self>, Error> {
        if input.records.is_empty() {
            return Ok(None);
        }
        let original = records
            .get_mut(..input.records.len())
            .ok_or(Error::Capacity)?;
        let mut minimum_relative: Option<u64> = None;
        let mut has_private = false;
        for (slot, record) in original.iter_mut().zip(input.records.iter()) {
            let record = record?;
            record.validate_fixed_size()?;
            if destinations.local() {
                has_private |= record.flags.contains(RecordFlags::PRIVATE);
                if record.has_relative_expiration() {
                    minimum_relative =
                        Some(minimum_relative.map_or(record.expiration_time, |ttl| {
                            ttl.min(record.expiration_time)
                        }));
                }
            }
            *slot = record;
        }
        let now = observation.received_at();
        let local = if destinations.local() {
            let expiration = if input.source_expiry <= now {
                observation.withdrawal_deadline(input.source_expiry, original)?
            } else {
                input.source_expiry
            };
            Some(Lifetime {
                expiration,
                minimum_relative,
            })
        } else {
            None
        };
        Ok(Some(Self {
            original,
            label: input.label,
            local,
            has_private,
            now,
            destinations,
        }))
    }

    /// If a public projection exists and no source record is private, the
    /// same normalized records serve both lanes. Their lifetimes stay separate.
    pub(crate) fn shared_local_lifetime(&self) -> Option<Lifetime> {
        if self.has_private { None } else { self.local }
    }

    pub(crate) fn project<'out>(
        &self,
        lane: Lane,
        scratch: &'out mut [RecordData<'data>],
        indices: &mut [usize],
        critical: fn(RecordType) -> bool,
    ) -> Result<Option<Projection<'out, 'data>>, Error> {
        let filter = match lane {
            Lane::Public => Filter::OMIT_PRIVATE,
            Lane::Local => Filter::NONE,
        };
        let selected = normalize_records(
            self.label,
            self.original,
            self.now,
            filter,
            scratch,
            indices,
            critical,
        )?;
        // Some NAMESTORE implementations append the apex nickname even to a
        // tombstone-only row. A supplemental nickname cannot stand on its own.
        let count = if selected.records().iter().all(|record| {
            record.record_type == RecordType::NICK
                && record.flags.contains(RecordFlags::SUPPLEMENTAL)
        }) {
            0
        } else {
            selected.records().len()
        };
        let Lifetime {
            expiration,
            minimum_relative,
        } = match lane {
            Lane::Public if count == 0 => return Ok(None),
            Lane::Public
                if self.destinations == Destinations::PublicOnly
                    && selected.expires() <= self.now =>
            {
                return Err(Error::Deadline);
            }
            Lane::Public => Lifetime {
                expiration: selected.expires(),
                minimum_relative: selected
                    .records()
                    .iter()
                    .filter(|r| r.has_relative_expiration())
                    .map(|r| r.expiration_time)
                    .min(),
            },
            Lane::Local => self.local.ok_or(Error::Conflict)?,
        };
        let private = matches!(lane, Lane::Local)
            && self.has_private
            && selected.records()[..count]
                .iter()
                .any(|r| r.flags.contains(RecordFlags::PRIVATE));
        let records = &mut scratch[..count];
        for record in records.iter_mut().filter(|r| r.has_relative_expiration()) {
            record.expiration_time = self.now.saturating_add(record.expiration_time);
            record.flags = record.flags.without(RecordFlags::RELATIVE_EXPIRATION);
        }
        Ok(Some(Projection {
            records,
            expiration,
            minimum_relative,
            private,
        }))
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Values {
    Public(u64),
    Local(u64),
    Shared(u64),
    Distinct { public: u64, local: u64 },
}

impl Values {
    pub(crate) fn minima(
        public: Option<u64>,
        local: Option<u64>,
        shared: bool,
    ) -> Result<Self, Error> {
        match (public, local) {
            (Some(public), Some(local)) if shared => Ok(Self::Shared(public.max(local))),
            (Some(public), Some(local)) => Ok(Self::Distinct { public, local }),
            (Some(public), None) => Ok(Self::Public(public)),
            (None, Some(local)) => Ok(Self::Local(local)),
            (None, None) => Err(Error::InvalidInput),
        }
    }

    pub(crate) const fn public(self) -> Option<u64> {
        match self {
            Self::Public(n) | Self::Shared(n) => Some(n),
            Self::Distinct { public, .. } => Some(public),
            Self::Local(_) => None,
        }
    }

    pub(crate) const fn local(self) -> Option<u64> {
        match self {
            Self::Local(n) | Self::Shared(n) => Some(n),
            Self::Distinct { local, .. } => Some(local),
            Self::Public(_) => None,
        }
    }

    pub(crate) fn maximum(self) -> u64 {
        match self {
            Self::Public(n) | Self::Local(n) | Self::Shared(n) => n,
            Self::Distinct { public, local } => public.max(local),
        }
    }

    pub(crate) const fn allocations(self) -> u8 {
        if matches!(self, Self::Distinct { .. }) {
            2
        } else {
            1
        }
    }

    pub(crate) fn after(self, previous: Option<u64>) -> Result<Self, Error> {
        let next = previous
            .map(|n| n.checked_add(1).ok_or(Error::Overflow))
            .transpose()?;
        let floor = |minimum: u64| next.map_or(minimum, |n| minimum.max(n));
        Ok(match self {
            Self::Public(n) => Self::Public(floor(n)),
            Self::Local(n) => Self::Local(floor(n)),
            Self::Shared(n) => Self::Shared(floor(n)),
            Self::Distinct { public, local } => {
                let public = floor(public);
                let local = local.max(public.checked_add(1).ok_or(Error::Overflow)?);
                Self::Distinct { public, local }
            }
        })
    }

    pub(crate) fn meets(self, minimum: Self) -> bool {
        match (self, minimum) {
            (Self::Public(n), Self::Public(floor))
            | (Self::Local(n), Self::Local(floor))
            | (Self::Shared(n), Self::Shared(floor)) => n >= floor,
            (
                Self::Distinct { public, local },
                Self::Distinct {
                    public: p,
                    local: l,
                },
            ) => public >= p && local >= l && local > public,
            _ => false,
        }
    }
}
