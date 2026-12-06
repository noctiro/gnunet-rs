//! Canonical directory of immutable objects selected by a working checkpoint.

mod objects;

use super::{Body, Failure, failure};
use gnunet_types::Error;
use std::{borrow::Cow, ffi::OsStr, num::NonZeroU64, sync::Arc};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"GNSROOT1";
const HEADER_BYTES: usize = MAGIC.len() + size_of::<u16>();
const ENTRY_BYTES: usize = size_of::<u64>() + size_of::<u32>() + 64;
const OBJECT_PREFIX: &str = "snapshot.object.";

/// A file selected by a verified root under one original writer lease.
#[derive(Clone, Debug)]
pub struct ObjectId {
    owner: Arc<()>,
    name: ObjectName,
}

impl ObjectId {
    /// The emission that wrote this immutable object.
    #[must_use]
    pub const fn emission(&self) -> NonZeroU64 {
        self.name.0
    }
}

impl PartialEq for ObjectId {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.owner, &other.owner) && self.name == other.name
    }
}
impl Eq for ObjectId {}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct ObjectName(NonZeroU64);

impl ObjectName {
    fn filename(self) -> String {
        format!("{OBJECT_PREFIX}{:016x}", self.0)
    }

    pub(super) fn parse(name: &OsStr) -> Option<Self> {
        let digits = name.to_str()?.strip_prefix(OBJECT_PREFIX)?;
        if digits.len() != 16
            || !digits
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        Some(Self(NonZeroU64::new(
            u64::from_str_radix(digits, 16).ok()?,
        )?))
    }
}

/// Bounds for immutable objects referenced by one root, excluding the checkpoint.
#[derive(Clone, Copy, Debug)]
pub struct ObjectLimits {
    /// Maximum selected objects.
    pub count: u16,
    /// Maximum serialized bytes per object.
    pub bytes: u32,
    /// Maximum total selected object bytes.
    pub total_bytes: u64,
}

/// One owned checkpoint and, optionally, one immutable object edit.
/// Existing selections carry forward unless an exact selected ID is replaced.
pub struct SnapshotCut {
    pub(super) checkpoint: Body,
    pub(super) object: Option<ObjectEdit>,
}

impl SnapshotCut {
    /// Prepare an ordinary checkpoint preserving any currently selected objects.
    #[must_use]
    pub fn checkpoint(body: impl Into<Body>) -> Self {
        Self {
            checkpoint: body.into(),
            object: None,
        }
    }

    /// Prepare a checkpoint that selects a new immutable object.
    #[must_use]
    pub fn append_object(body: impl Into<Body>, object: Zeroizing<Vec<u8>>) -> Self {
        Self {
            checkpoint: body.into(),
            object: Some(ObjectEdit {
                previous: None,
                bytes: object,
            }),
        }
    }

    /// Prepare a checkpoint that selects a new immutable version of an object.
    #[must_use]
    pub fn replace_object(
        body: impl Into<Body>,
        previous: ObjectId,
        object: Zeroizing<Vec<u8>>,
    ) -> Self {
        Self {
            checkpoint: body.into(),
            object: Some(ObjectEdit {
                previous: Some(previous),
                bytes: object,
            }),
        }
    }

    /// Borrow the checkpoint body without the storage directory or object bytes.
    #[must_use]
    pub const fn body(&self) -> &Body {
        &self.checkpoint
    }

    #[cfg(feature = "worker")]
    pub(crate) fn into_checkpoint(self) -> Body {
        self.checkpoint
    }
}

pub(super) struct ObjectEdit {
    previous: Option<ObjectId>,
    bytes: Zeroizing<Vec<u8>>,
}

#[derive(Clone, Copy)]
pub(super) struct Record {
    name: ObjectName,
    len: u32,
    digest: [u8; 64],
}

pub(super) struct Selection {
    owner: Arc<()>,
    checkpoint_bytes: usize,
    limits: ObjectLimits,
    records: Vec<Record>,
    retired: Option<ObjectName>,
    directory_sync: super::DirectorySync,
}

impl Selection {
    fn locate(&self, id: &ObjectId) -> Result<usize, Failure> {
        if !Arc::ptr_eq(&id.owner, &self.owner) {
            return Err(failure("object-owner", Error::StaleGeneration, None));
        }
        self.records
            .binary_search_by_key(&id.name, |record| record.name)
            .map_err(|_| failure("object-not-selected", Error::NotFound, None))
    }

    pub(super) fn new(checkpoint_bytes: usize, limits: ObjectLimits) -> Result<Self, Failure> {
        if limits.count == 0 || limits.bytes == 0 || limits.total_bytes == 0 {
            return Err(failure("object-limits", Error::InvalidInput, None));
        }
        Ok(Self {
            owner: Arc::new(()),
            checkpoint_bytes,
            limits,
            records: Vec::new(),
            retired: None,
            directory_sync: super::DirectorySync::Unavailable,
        })
    }

    pub(super) fn max_directory_bytes(&self) -> usize {
        HEADER_BYTES + usize::from(self.limits.count) * ENTRY_BYTES
    }

    pub(super) fn decode(
        &self,
        input: &mut super::RecoveryBody<'_>,
    ) -> Result<Vec<Record>, Failure> {
        let magic = read_field::<8>(input)?;
        let count = u16::from_be_bytes(read_field(input)?);
        if &magic != MAGIC || count > self.limits.count {
            return Err(failure("object-directory-format", Error::Storage, None));
        }
        let count = usize::from(count);
        let body_len = input
            .remaining()
            .checked_sub(count * ENTRY_BYTES)
            .ok_or_else(|| failure("object-directory-size", Error::Storage, None))?;
        if body_len > self.checkpoint_bytes {
            return Err(failure("checkpoint-size", Error::Capacity, None));
        }
        let mut records = Vec::<Record>::new();
        records
            .try_reserve_exact(count)
            .map_err(|_| failure("object-directory-allocation", Error::Capacity, None))?;
        let mut total = 0u64;
        for _ in 0..count {
            let generation = u64::from_be_bytes(read_field(input)?);
            let name = ObjectName(NonZeroU64::new(generation).ok_or_else(invalid_record)?);
            let len = u32::from_be_bytes(read_field(input)?);
            let digest = read_field(input)?;
            total += u64::from(len);
            if name.0 > input.generation()
                || records.last().is_some_and(|record| record.name >= name)
                || len == 0
                || len > self.limits.bytes
                || total > self.limits.total_bytes
            {
                return Err(invalid_record());
            }
            records.push(Record { name, len, digest });
        }
        Ok(records)
    }

    fn directory(
        &self,
        replaced: Option<usize>,
        added: Option<Record>,
    ) -> Result<Cow<'static, [u8]>, Failure> {
        let count =
            self.records.len() + usize::from(added.is_some()) - usize::from(replaced.is_some());
        let count = u16::try_from(count)
            .ok()
            .filter(|&count| count <= self.limits.count)
            .ok_or_else(|| failure("object-directory-size", Error::Capacity, None))?;
        if count == 0 {
            const EMPTY: [u8; HEADER_BYTES] = {
                let mut bytes = [0; HEADER_BYTES];
                bytes.split_at_mut(MAGIC.len()).0.copy_from_slice(MAGIC);
                bytes
            };
            return Ok(Cow::Borrowed(&EMPTY));
        }
        let mut output = Vec::new();
        output
            .try_reserve_exact(HEADER_BYTES + usize::from(count) * ENTRY_BYTES)
            .map_err(|_| failure("object-directory-allocation", Error::Capacity, None))?;
        output.extend_from_slice(MAGIC);
        output.extend_from_slice(&count.to_be_bytes());
        let mut total = 0u64;
        for record in self
            .records
            .iter()
            .enumerate()
            .filter_map(|(index, record)| (Some(index) != replaced).then_some(*record))
            .chain(added)
        {
            total += u64::from(record.len);
            output.extend_from_slice(&record.name.0.get().to_be_bytes());
            output.extend_from_slice(&record.len.to_be_bytes());
            output.extend_from_slice(&record.digest);
        }
        if total > self.limits.total_bytes {
            return Err(failure("object-total-size", Error::Capacity, None));
        }
        Ok(Cow::Owned(output))
    }
}

fn invalid_record() -> Failure {
    failure("object-directory-entry", Error::Storage, None)
}

fn read_field<const N: usize>(input: &mut super::RecoveryBody<'_>) -> Result<[u8; N], Failure> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}
