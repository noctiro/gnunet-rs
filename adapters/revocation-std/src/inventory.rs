//! Append-only durable revocations with a separate public-key index.

use gnunet_gnsrecord::ZoneKey;
use gnunet_revocation::{
    CheckedCertificate, KEY_BYTES, PROOF_BYTES, PUBLIC_KEY_OFFSET, Proof, RevocationConfig,
};
use gnunet_snapshot_host::{
    Namespace,
    backend::{Body, Committed, Loaded},
    fixed_rows::{self, RowEdit},
};
use gnunet_types::Error;
use std::{fmt, ops::Range};

#[cfg(test)]
mod tests;

const MAGIC: &[u8; 8] = b"GNRVDB01";
const HEADER: usize = 16;
const COUNT: Range<usize> = 8..12;
const SCORE: usize = 8;
const WORK_BITS: usize = 12;
const EPOCH: usize = 16;
const PROOF: usize = 24;
const FACT: usize = PROOF + PROOF_BYTES;
const KEY: Range<usize> = PROOF + PUBLIC_KEY_OFFSET..PROOF + PUBLIC_KEY_OFFSET + KEY_BYTES;
type Rows = fixed_rows::Image<HEADER, FACT>;

pub(super) fn size_for(maximum: usize) -> Result<usize, Error> {
    u32::try_from(maximum).map_err(|_| Error::Capacity)?;
    Rows::encoded_len(maximum).ok_or(Error::Overflow)
}

fn field<const N: usize>(bytes: &[u8], offset: usize) -> [u8; N] {
    std::array::from_fn(|index| bytes[offset + index])
}

/// A borrowed durable row. It exposes the original public certificate and
/// admission metadata without creating a fresh verification receipt.
#[derive(Clone, Copy)]
pub struct StoredFact<'a>(&'a [u8; FACT]);

impl fmt::Debug for StoredFact<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredFact")
            .field("accepted_at", &self.accepted_at())
            .field("score", &self.score())
            .finish_non_exhaustive()
    }
}

impl<'a> StoredFact<'a> {
    /// Borrow the exact certificate for an outgoing message or inspection.
    /// Decoding does not repeat signature or work verification.
    pub fn proof(self) -> Result<Proof<'a>, Error> {
        Proof::parse(&self.0[PROOF..])
    }

    /// Work score recorded at the original acceptance.
    #[must_use]
    pub fn score(self) -> u32 {
        u32::from_be_bytes(field(self.0, SCORE))
    }

    /// Policy used by that acceptance.
    #[must_use]
    pub fn policy(self) -> RevocationConfig {
        RevocationConfig {
            matching_bits: u32::from_be_bytes(field(self.0, WORK_BITS)),
            epoch_duration: u64::from_be_bytes(field(self.0, EPOCH)),
        }
    }

    /// UTC time of the original acceptance.
    #[must_use]
    pub fn accepted_at(self) -> u64 {
        u64::from_be_bytes(field(self.0, 0))
    }

    fn validate(self) -> Result<(), Error> {
        let proof = self.proof()?;
        let score = self.score();
        let policy = self.policy();
        if score > 512
            || policy.matching_bits >= 512
            || policy.epoch_duration == 0
            || !proof.ordered()
            || gnunet_block::revocation::valid_at(
                score,
                policy,
                proof.timestamp(),
                self.accepted_at(),
            ) != gnunet_block::ReturnValue::Yes
        {
            return Err(Error::Malformed);
        }
        Ok(())
    }
}

/// Permanent accepted facts in publication order, backed by their canonical
/// snapshot bytes. A prepared append never changes the current inventory.
pub struct Inventory {
    image: Rows,
    index: Vec<u32>,
    generation: u64,
    maximum: usize,
    blocked: bool,
}

impl fmt::Debug for Inventory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Inventory")
            .field("facts", &self.len())
            .field("generation", &self.generation)
            .field("blocked", &self.blocked)
            .finish_non_exhaustive()
    }
}

#[must_use]
pub(super) struct Planned {
    update: fixed_rows::Update<HEADER, FACT>,
    ordinal: u32,
    position: usize,
}

fn index(image: &Rows) -> Result<Vec<u32>, Error> {
    let rows = image.rows();
    let count = u32::try_from(rows.len()).map_err(|_| Error::Capacity)?;
    let mut index = Vec::new();
    index
        .try_reserve_exact(rows.len())
        .map_err(|_| Error::Capacity)?;
    index.extend(0..count);
    let key = |ordinal: u32| &rows[ordinal as usize][KEY];
    index.sort_unstable_by(|&left, &right| key(left).cmp(key(right)));
    if index.windows(2).any(|pair| key(pair[0]) == key(pair[1])) {
        return Err(Error::Conflict);
    }
    Ok(index)
}

impl Inventory {
    /// Recover actual marked storage, preserving the original append order.
    ///
    /// # Errors
    /// Refuses a foreign or missing image, corrupt rows, duplicate keys or an
    /// inventory that exceeds the declared bounds.
    pub fn recover(loaded: Loaded, maximum: usize, body_bytes: usize) -> Result<Self, Error> {
        if loaded.namespace() != Namespace::Revocation || maximum == 0 || body_bytes < HEADER {
            return Err(Error::Authentication);
        }
        let limit = size_for(maximum)?;
        if limit > body_bytes {
            return Err(Error::Capacity);
        }
        let generation = loaded.generation();
        if generation == 0 && !loaded.created_directory() {
            return Err(Error::OutcomeUnknown);
        }
        let bytes = loaded.into_body();
        let image = if generation == 0 {
            if !bytes.is_empty() {
                return Err(Error::Malformed);
            }
            let mut header = [0; HEADER];
            header[..MAGIC.len()].copy_from_slice(MAGIC);
            Rows::empty(header, limit)?
        } else {
            let header = bytes.first_chunk::<HEADER>().ok_or(Error::Malformed)?;
            let count = u32::from_be_bytes(field(header, COUNT.start)) as usize;
            if &header[..MAGIC.len()] != MAGIC
                || header[COUNT.end..] != [0; 4]
                || bytes.len() > limit
                || Rows::encoded_len(count) != Some(bytes.len())
            {
                return Err(Error::Malformed);
            }
            let image = Rows::from_bytes(bytes, limit)?;
            for row in image.rows() {
                StoredFact(row).validate()?;
            }
            image
        };
        Ok(Self {
            index: index(&image)?,
            image,
            generation,
            maximum,
            blocked: false,
        })
    }

    pub(super) fn genesis_body(&mut self) -> Result<Body, Error> {
        let (body, _unchanged) = self.image.prepare(*self.image.header(), None)?;
        Ok(body)
    }

    pub(super) fn finish_genesis(&mut self, committed: Committed) -> Result<(), Error> {
        if self.generation != 0
            || committed.namespace() != Namespace::Revocation
            || committed.generation() != 1
        {
            self.fence();
            return Err(Error::OutcomeUnknown);
        }
        self.generation = committed.generation();
        Ok(())
    }

    /// Number of actual durable accepted facts.
    #[must_use]
    pub fn len(&self) -> usize {
        self.image.rows().len()
    }

    /// Whether no durable accepted fact exists.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.image.rows().is_empty()
    }

    /// Actual committed storage generation, independent of network writes.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub(super) const fn is_blocked(&self) -> bool {
        self.blocked
    }

    pub(super) fn fence(&mut self) {
        self.blocked = true;
    }

    fn locate(&self, key: &[u8]) -> Result<usize, usize> {
        let rows = self.image.rows();
        self.index
            .binary_search_by(|&ordinal| rows[ordinal as usize][KEY].cmp(key))
    }

    /// Permanent known-revoked result. Expiry cannot revive accepted keys.
    #[must_use]
    pub fn revoked(&self, key: ZoneKey) -> bool {
        self.locate(&key.to_wire()).is_ok()
    }

    /// Borrow one fact by its stable append ordinal for a replication cursor.
    #[must_use]
    pub fn fact(&self, ordinal: usize) -> Option<StoredFact<'_>> {
        self.image.rows().get(ordinal).map(StoredFact)
    }

    /// Iterate durable facts in their original append order.
    pub fn facts(&self) -> impl ExactSizeIterator<Item = StoredFact<'_>> {
        self.image.rows().iter().map(StoredFact)
    }

    pub(super) fn plan(
        &mut self,
        checked: CheckedCertificate,
        policy: RevocationConfig,
        now: u64,
    ) -> Result<(Body, Planned), Error> {
        if self.blocked {
            return Err(Error::OutcomeUnknown);
        }
        if self.generation == 0 {
            return Err(Error::NotReady);
        }
        if !checked.current_at(policy, now)? {
            return Err(Error::Authentication);
        }
        self.generation.checked_add(1).ok_or(Error::Overflow)?;
        let policy = checked.policy();
        let mut row = [0; FACT];
        row[..SCORE].copy_from_slice(&checked.checked_at().to_be_bytes());
        row[SCORE..WORK_BITS].copy_from_slice(&checked.score().to_be_bytes());
        row[WORK_BITS..EPOCH].copy_from_slice(&policy.matching_bits.to_be_bytes());
        row[EPOCH..PROOF].copy_from_slice(&policy.epoch_duration.to_be_bytes());
        row[PROOF..].copy_from_slice(checked.certificate().bytes());
        self.prepare(row)
    }

    fn prepare(&mut self, row: [u8; FACT]) -> Result<(Body, Planned), Error> {
        if !self.image.can_insert() {
            return Err(Error::Capacity);
        }
        let position = self.locate(&row[KEY]).err().ok_or(Error::Conflict)?;
        let index = self.len();
        let ordinal = u32::try_from(index).map_err(|_| Error::Capacity)?;
        let count = ordinal.checked_add(1).ok_or(Error::Overflow)?;
        if index + 1 > self.index.capacity() {
            let target = self
                .index
                .capacity()
                .saturating_mul(2)
                .max(index + 1)
                .min(self.maximum);
            self.index
                .try_reserve_exact(target - self.index.len())
                .map_err(|_| Error::Capacity)?;
        }
        let mut header = *self.image.header();
        header[COUNT].copy_from_slice(&count.to_be_bytes());
        let (body, update) = self
            .image
            .prepare(header, Some(RowEdit::Insert { index, row }))?;
        Ok((
            body,
            Planned {
                update,
                ordinal,
                position,
            },
        ))
    }

    pub(super) fn publish(&mut self, planned: Planned, committed: Committed) -> Result<(), Error> {
        if committed.namespace() != Namespace::Revocation
            || self.generation.checked_add(1) != Some(committed.generation())
            || planned.ordinal as usize != self.len()
            || self.index.capacity() == self.index.len()
            || planned.position > self.index.len()
            || self.image.install(planned.update).is_err()
        {
            self.fence();
            return Err(Error::OutcomeUnknown);
        }
        self.index.insert(planned.position, planned.ordinal);
        self.generation = committed.generation();
        Ok(())
    }
}
