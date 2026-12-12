use super::{
    TreeBudget, TreeError, TreeLimits,
    metadata::{MetadataBody, metadata},
};
use crate::input_tree::{FrameSource, Kind, SourceError, Stamp};
use gnunet_fs::{Content, Location, Uri, directory as dir, metadata as md};
use gnunet_types::Error as ProtocolError;
use std::{fs::File, num::NonZeroUsize, path::PathBuf};

pub(crate) fn add_usize(
    total: usize,
    amount: usize,
    limit: usize,
    budget: TreeBudget,
) -> Result<usize, TreeError> {
    total
        .checked_add(amount)
        .filter(|next| *next <= limit)
        .ok_or(TreeError::Limit(budget))
}
pub(crate) fn add_u64(
    total: u64,
    amount: u64,
    limit: u64,
    budget: TreeBudget,
) -> Result<u64, TreeError> {
    total
        .checked_add(amount)
        .filter(|next| *next <= limit)
        .ok_or(TreeError::Limit(budget))
}
pub(crate) struct Entry {
    pub(crate) content: Option<Content>,
    pub(crate) location: Option<NonZeroUsize>,
    pub(crate) metadata: MetadataBody,
    pub(crate) record_bound: usize,
}
impl Entry {
    pub(super) fn target(
        &self,
        locations: &[(usize, Location)],
    ) -> Result<Uri<'static>, ProtocolError> {
        let content = self.content.ok_or(ProtocolError::NotReady)?;
        match self.location {
            Some(slot) => locations
                .get(slot.get() - 1)
                .filter(|(_, location)| location.content() == content)
                .map(|(_, location)| Uri::Location(*location))
                .ok_or(ProtocolError::InvalidInput),
            None => Ok(content.uri()),
        }
    }
}
pub(crate) struct Frame {
    pub(crate) source: FrameSource,
    pub(crate) entries: Vec<Entry>,
    pub(crate) next: usize,
    pub(crate) path: PathBuf,
    pub(crate) parent_slot: Option<usize>,
    pub(crate) metadata_bytes: usize,
    pub(crate) record_bytes: usize,
}
/// A directory opened through an observed entry of its parent frame.
pub(crate) struct ParentEntry {
    pub(crate) index: usize,
    pub(crate) stamp: Stamp,
}

pub(crate) struct Ledger<'limits> {
    limits: &'limits TreeLimits,
    entries: u64,
    names: usize,
    pub(crate) metadata: usize,
    pub(crate) records: usize,
    pub(crate) total_metadata: u64,
    pub(crate) total_records: u64,
    pub(crate) file_bytes: u64,
    pub(crate) directory_bytes: u64,
    pub(crate) encoded_bytes: u128,
    pub(crate) stored_bytes: u128,
}

impl<'limits> Ledger<'limits> {
    pub(crate) fn new(limits: &'limits TreeLimits) -> Self {
        Self {
            limits,
            entries: 0,
            names: 0,
            metadata: 0,
            records: 0,
            total_metadata: 0,
            total_records: 0,
            file_bytes: 0,
            directory_bytes: 0,
            encoded_bytes: 0,
            stored_bytes: 0,
        }
    }

    pub(crate) fn entries(&self) -> u64 {
        self.entries
    }

    pub(crate) fn release_names(&mut self, frame: &mut Frame) {
        self.names -= std::mem::take(&mut frame.source.names_bytes);
        frame.source.names = Vec::new();
    }

    pub(crate) fn release(&mut self, frame: Frame) {
        self.names -= frame.source.names_bytes;
        self.metadata -= frame.metadata_bytes;
        self.records -= frame.record_bytes;
    }
}

pub(crate) fn chk_record_bound(metadata_bytes: usize) -> Result<usize, TreeError> {
    let longest_chk = Content {
        key: [0; 64],
        query: [0; 64],
        size: u64::MAX,
    };
    dir::PreparedEntry::prefix_bytes(longest_chk.uri())?
        .checked_add(metadata_bytes)
        .ok_or_else(|| ProtocolError::Overflow.into())
}

/// Shared bounded source frame for immediate and prepared trees.
pub(crate) fn frame(
    file: File,
    path: PathBuf,
    parent: Option<ParentEntry>,
    ledger: &mut Ledger<'_>,
    root_metadata: md::Wire<'_>,
) -> Result<Frame, TreeError> {
    let limits = ledger.limits;
    let left = limits
        .max_entries
        .checked_sub(ledger.entries)
        .ok_or(TreeError::Limit(TreeBudget::Entries))?;
    let source = FrameSource::scan(
        file,
        limits
            .max_children
            .min(usize::try_from(left).unwrap_or(usize::MAX)),
        limits.max_name_bytes,
        limits.max_retained_name_bytes.saturating_sub(ledger.names),
    )?;
    if parent
        .as_ref()
        .is_some_and(|parent| parent.stamp != source.stamp)
    {
        return Err(SourceError::Changed.into());
    }
    let count = u64::try_from(source.names.len()).map_err(|_| ProtocolError::Overflow)?;
    // Discovery remains observable even if the frame's metadata cannot be admitted.
    ledger.entries = add_u64(
        ledger.entries,
        count,
        limits.max_entries,
        TreeBudget::Entries,
    )?;
    let names = add_usize(
        ledger.names,
        source.names_bytes,
        limits.max_retained_name_bytes,
        TreeBudget::Path,
    )?;
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(source.names.len())
        .map_err(|_| ProtocolError::Capacity)?;
    let mut metadata_bytes = root_metadata.bytes().len();
    let mut record_bytes = 0usize;
    let mut terminated = Vec::new();
    for name in &source.names {
        let bytes = crate::input_tree::protocol_name(&name.native)?;
        let length = bytes.len().checked_add(1).ok_or(ProtocolError::Overflow)?;
        terminated.clear();
        terminated
            .try_reserve_exact(length)
            .map_err(|_| ProtocolError::Capacity)?;
        terminated.extend_from_slice(bytes);
        terminated.push(0);
        let items = [
            md::Item {
                kind: md::GNUNET_ORIGINAL_FILENAME,
                format: md::Format::CString,
                data: &terminated,
                plugin: None,
                mime: None,
            },
            dir::MIME_ITEM,
        ];
        let bytes = metadata(
            &items[..if name.stamp.kind == Kind::Directory {
                2
            } else {
                1
            }],
            limits.max_metadata_bytes,
        )?;
        let length = chk_record_bound(bytes.as_ref().len())?;
        if length > limits.max_record_bytes {
            return Err(TreeError::Limit(TreeBudget::Records));
        }
        metadata_bytes = add_usize(
            metadata_bytes,
            bytes.as_ref().len(),
            limits
                .max_retained_metadata_bytes
                .saturating_sub(ledger.metadata),
            TreeBudget::Metadata,
        )?;
        record_bytes = add_usize(
            record_bytes,
            length,
            limits
                .max_retained_record_bytes
                .saturating_sub(ledger.records),
            TreeBudget::Records,
        )?;
        entries.push(Entry {
            content: None,
            location: None,
            metadata: MetadataBody::local(bytes),
            record_bound: length,
        });
    }
    let metadata = add_usize(
        ledger.metadata,
        metadata_bytes,
        limits.max_retained_metadata_bytes,
        TreeBudget::Metadata,
    )?;
    let records = add_usize(
        ledger.records,
        record_bytes,
        limits.max_retained_record_bytes,
        TreeBudget::Records,
    )?;
    let total_metadata = add_u64(
        ledger.total_metadata,
        u64::try_from(metadata_bytes).map_err(|_| ProtocolError::Overflow)?,
        limits.max_total_metadata_bytes,
        TreeBudget::Metadata,
    )?;
    let total_records = add_u64(
        ledger.total_records,
        u64::try_from(record_bytes).map_err(|_| ProtocolError::Overflow)?,
        limits.max_total_record_bytes,
        TreeBudget::Records,
    )?;
    ledger.names = names;
    ledger.metadata = metadata;
    ledger.records = records;
    ledger.total_metadata = total_metadata;
    ledger.total_records = total_records;
    Ok(Frame {
        source,
        entries,
        next: 0,
        path,
        parent_slot: parent.map(|parent| parent.index),
        metadata_bytes,
        record_bytes,
    })
}
