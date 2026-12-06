use super::{TreeBudget, TreeError};
use gnunet_fs::{directory as dir, metadata as md};
use gnunet_types::Error as ProtocolError;
#[cfg(feature = "extraction")]
use std::num::NonZeroUsize;

fn allocation(length: usize) -> Result<Vec<u8>, TreeError> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| ProtocolError::Capacity)?;
    bytes.resize(length, 0);
    Ok(bytes)
}
pub(crate) fn metadata_limits(cap: usize) -> md::Limits {
    md::Limits {
        max_coded_bytes: cap,
        max_plain_bytes: cap,
        max_entries: cap / md::ENTRY_BYTES,
    }
}

/// Retain only the wire bytes charged by the tree ledger.
pub(crate) fn compact_metadata(mut bytes: Vec<u8>) -> Result<Box<[u8]>, ProtocolError> {
    if bytes.capacity() != bytes.len() {
        let mut compact = Vec::new();
        compact
            .try_reserve_exact(bytes.len())
            .map_err(|_| ProtocolError::Capacity)?;
        compact.extend_from_slice(&bytes);
        bytes = compact;
    }
    if bytes.capacity() != bytes.len() {
        return Err(ProtocolError::Capacity);
    }
    Ok(bytes.into_boxed_slice())
}

pub(crate) fn metadata(
    items: &[md::Item<'_>],
    cap: usize,
) -> Result<md::OwnedUncompressed, TreeError> {
    let mut order = [0; 2];
    let max_entries = order.len();
    if items.len() > max_entries {
        return Err(ProtocolError::Capacity.into());
    }
    let mut length = md::HEADER_BYTES;
    for item in items {
        length = length
            .checked_add(item.encoded_len()?)
            .ok_or(ProtocolError::Overflow)?;
    }
    if length > cap {
        return Err(TreeError::Limit(TreeBudget::Metadata));
    }
    let mut bytes = allocation(length)?;
    let report = md::write_uncompressed(
        items,
        &mut order,
        &mut bytes,
        md::Limits {
            max_coded_bytes: cap,
            max_plain_bytes: cap,
            max_entries,
        },
        md::Options {
            max_output_bytes: cap,
            ..Default::default()
        },
    )?;
    bytes.truncate(report.wire_bytes);
    md::OwnedUncompressed::validate(compact_metadata(bytes)?, metadata_limits(cap))?
        .ok_or_else(|| dir::Error::NullMetadata.into())
}
#[cfg(feature = "extraction")]
#[derive(Clone, Copy)]
pub(crate) struct MetadataSlot(NonZeroUsize);
#[cfg(feature = "extraction")]
impl MetadataSlot {
    pub(crate) fn from_index(index: usize) -> Option<Self> {
        index.checked_add(1).and_then(NonZeroUsize::new).map(Self)
    }

    pub(crate) fn index(self) -> usize {
        self.0.get() - 1
    }
}

/// The directory owns its bytes; the optional ticket binds a pending archive.
pub(crate) struct MetadataBody<T = md::OwnedUncompressed> {
    bytes: T,
    #[cfg(feature = "extraction")]
    archive: Option<MetadataSlot>,
}
impl<T> MetadataBody<T> {
    pub(crate) fn local(bytes: T) -> Self {
        Self {
            bytes,
            #[cfg(feature = "extraction")]
            archive: None,
        }
    }

    #[cfg(feature = "extraction")]
    pub(crate) fn pending(bytes: T, archive: MetadataSlot) -> Self {
        Self {
            bytes,
            archive: Some(archive),
        }
    }

    pub(crate) fn try_map<U, E>(
        self,
        f: impl FnOnce(T) -> Result<U, E>,
    ) -> Result<MetadataBody<U>, E> {
        Ok(MetadataBody {
            bytes: f(self.bytes)?,
            #[cfg(feature = "extraction")]
            archive: self.archive,
        })
    }

    #[cfg(feature = "extraction")]
    pub(super) fn archive_pending(&self) -> bool {
        self.archive.is_some()
    }
}

impl MetadataBody {
    pub(crate) fn checked(&self) -> &md::OwnedUncompressed {
        &self.bytes
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

#[cfg(feature = "extraction")]
impl<T: AsRef<[u8]>> MetadataBody<T> {
    pub(crate) fn finish_archive<E>(
        &mut self,
        finish: impl FnOnce(MetadataSlot, &[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        if let Some(slot) = self.archive {
            finish(slot, self.bytes.as_ref())?;
            self.archive = None;
        }
        Ok(())
    }
}
