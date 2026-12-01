//! Bounded source frames and workspace for official directory plans.
use super::{TreeBudget, TreeLimits, TreePublishCause};
use crate::input_tree::FrameSource;
use crate::input_tree::{Kind, Stamp};
use gnunet_fs::{Content, Location, Uri, directory as dir, metadata as md};
use gnunet_types::Error as ProtocolError;
use std::{fs::File, num::NonZeroUsize, path::PathBuf};

fn allocation(length: usize) -> Result<Vec<u8>, TreePublishCause> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| ProtocolError::Capacity)?;
    bytes.resize(length, 0);
    Ok(bytes)
}
pub(crate) fn add_usize(
    total: usize,
    amount: usize,
    limit: usize,
    budget: TreeBudget,
) -> Result<usize, TreePublishCause> {
    total
        .checked_add(amount)
        .filter(|next| *next <= limit)
        .ok_or(TreePublishCause::Limit(budget))
}
pub(crate) fn add_u64(
    total: u64,
    amount: u64,
    limit: u64,
    budget: TreeBudget,
) -> Result<u64, TreePublishCause> {
    total
        .checked_add(amount)
        .filter(|next| *next <= limit)
        .ok_or(TreePublishCause::Limit(budget))
}
pub(crate) fn metadata(items: &[md::Item<'_>], cap: usize) -> Result<Vec<u8>, TreePublishCause> {
    let mut length = md::HEADER_BYTES;
    for item in items {
        length = length
            .checked_add(md::ENTRY_BYTES)
            .and_then(|n| n.checked_add(item.data.len()))
            .and_then(|n| n.checked_add(item.plugin.map_or(0, <[u8]>::len)))
            .and_then(|n| n.checked_add(item.mime.map_or(0, <[u8]>::len)))
            .ok_or(ProtocolError::Overflow)?;
    }
    if length > cap {
        return Err(TreePublishCause::Limit(TreeBudget::Metadata));
    }
    let mut plain = allocation(length - md::HEADER_BYTES)?;
    let mut order = [0; 2];
    if items.len() > order.len() {
        return Err(ProtocolError::Capacity.into());
    }
    let plan = md::plan_uncompressed(
        items,
        &mut order[..items.len()],
        &mut plain,
        md::Limits {
            max_coded_bytes: cap,
            max_plain_bytes: cap,
            max_entries: 2,
        },
        md::Options {
            compression: md::Compression::Never,
            max_output_bytes: cap,
            ..Default::default()
        },
    )?;
    let mut bytes = allocation(plan.report().wire_bytes)?;
    plan.write(&mut bytes)?;
    Ok(bytes)
}
#[derive(Clone, Copy)]
pub(crate) struct MetadataSlot(NonZeroUsize);
impl MetadataSlot {
    pub(crate) fn from_index(index: usize) -> Option<Self> {
        index.checked_add(1).and_then(NonZeroUsize::new).map(Self)
    }

    pub(crate) fn index(self) -> usize {
        self.0.get() - 1
    }
}

/// The directory owns its bytes; the optional ticket binds a pending archive.
pub(crate) struct MetadataBody {
    bytes: Vec<u8>,
    archive: Option<MetadataSlot>,
}
impl MetadataBody {
    pub(crate) fn local(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            archive: None,
        }
    }

    pub(crate) fn pending(bytes: Vec<u8>, archive: MetadataSlot) -> Self {
        Self {
            bytes,
            archive: Some(archive),
        }
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn finish_archive<E>(
        &mut self,
        finish: impl FnOnce(MetadataSlot, &[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        if let Some(slot) = self.archive {
            finish(slot, &self.bytes)?;
            self.archive = None;
        }
        Ok(())
    }

    fn archive_pending(&self) -> bool {
        self.archive.is_some()
    }
}

pub(crate) struct Entry {
    pub(crate) content: Option<Content>,
    pub(crate) location: Option<NonZeroUsize>,
    pub(crate) metadata: MetadataBody,
    pub(crate) record_bound: usize,
}
impl Entry {
    fn target(&self, locations: &[(usize, Location)]) -> Result<Uri<'static>, ProtocolError> {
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
#[derive(Default)]
pub(crate) struct Ledger {
    pub(crate) names: usize,
    pub(crate) metadata: usize,
    pub(crate) records: usize,
    pub(crate) total_metadata: u64,
    pub(crate) total_records: u64,
    pub(crate) file_bytes: u64,
    pub(crate) directory_bytes: u64,
    pub(crate) encoded_bytes: u128,
    pub(crate) stored_bytes: u128,
}

pub(crate) fn chk_record_bound(metadata_bytes: usize) -> Result<usize, TreePublishCause> {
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
#[expect(
    clippy::too_many_arguments,
    reason = "Explicit original source, parent binding and shared global budgets"
)]
pub(crate) fn frame(
    file: File,
    path: PathBuf,
    parent_slot: Option<usize>,
    expected: Option<Stamp>,
    limits: TreeLimits,
    entries_seen: &mut u64,
    ledger: &mut Ledger,
    root_metadata: &[u8],
) -> Result<Frame, TreePublishCause> {
    let left = limits
        .max_entries
        .checked_sub(*entries_seen)
        .ok_or(TreePublishCause::Limit(TreeBudget::Entries))?;
    let source = FrameSource::scan(
        file,
        limits
            .max_children
            .min(usize::try_from(left).unwrap_or(usize::MAX)),
        limits.max_name_bytes,
        limits.max_retained_name_bytes.saturating_sub(ledger.names),
    )?;
    if expected.is_some_and(|expected| expected != source.stamp) {
        return Err(super::SourceError::Changed.into());
    }
    let count = u64::try_from(source.names.len()).map_err(|_| ProtocolError::Overflow)?;
    *entries_seen = add_u64(
        *entries_seen,
        count,
        limits.max_entries,
        TreeBudget::Entries,
    )?;
    ledger.names = add_usize(
        ledger.names,
        source.names_bytes,
        limits.max_retained_name_bytes,
        TreeBudget::Path,
    )?;
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(source.names.len())
        .map_err(|_| ProtocolError::Capacity)?;
    let mut metadata_bytes = root_metadata.len();
    let mut record_bytes = 0usize;
    for name in &source.names {
        let bytes = crate::input_tree::protocol_name(&name.native)?;
        let mut terminated =
            allocation(bytes.len().checked_add(1).ok_or(ProtocolError::Overflow)?)?;
        terminated[..bytes.len()].copy_from_slice(bytes);
        let items = [
            md::Item {
                kind: 180,
                format: md::Format::CString,
                data: &terminated,
                plugin: None,
                mime: None,
            },
            dir::MIME_ITEM,
        ];
        let bytes = metadata(
            &items[..if name.kind == Kind::Directory { 2 } else { 1 }],
            limits.max_metadata_bytes,
        )?;
        let length = chk_record_bound(bytes.len())?;
        if length > limits.max_record_bytes {
            return Err(TreePublishCause::Limit(TreeBudget::Records));
        }
        metadata_bytes = add_usize(
            metadata_bytes,
            bytes.len(),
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
    ledger.metadata = add_usize(
        ledger.metadata,
        metadata_bytes,
        limits.max_retained_metadata_bytes,
        TreeBudget::Metadata,
    )?;
    ledger.records = add_usize(
        ledger.records,
        record_bytes,
        limits.max_retained_record_bytes,
        TreeBudget::Records,
    )?;
    ledger.total_metadata = add_u64(
        ledger.total_metadata,
        u64::try_from(metadata_bytes).map_err(|_| ProtocolError::Overflow)?,
        limits.max_total_metadata_bytes,
        TreeBudget::Metadata,
    )?;
    ledger.total_records = add_u64(
        ledger.total_records,
        u64::try_from(record_bytes).map_err(|_| ProtocolError::Overflow)?,
        limits.max_total_record_bytes,
        TreeBudget::Records,
    )?;
    Ok(Frame {
        source,
        entries,
        next: 0,
        path,
        parent_slot,
        metadata_bytes,
        record_bytes,
    })
}

/// Recycled by the postorder walker, one directory at a time.
#[derive(Default)]
pub(crate) struct DirectoryWorkspace {
    prefixes: Vec<u8>,
    placements: Vec<dir::Placement>,
}
impl DirectoryWorkspace {
    pub(crate) fn prepare<'a>(
        &'a mut self,
        entries: &'a [Entry],
        root_metadata: &'a [u8],
        limits: TreeLimits,
        locations: &[(usize, Location)],
    ) -> Result<DirectoryPlan<'a>, TreePublishCause> {
        let md_limits = md::Limits {
            max_coded_bytes: limits.max_metadata_bytes,
            max_plain_bytes: limits.max_metadata_bytes,
            max_entries: limits.max_metadata_bytes / md::ENTRY_BYTES,
        };
        let bytes = entries.iter().try_fold(0usize, |total, entry| {
            let size = dir::PreparedEntry::prefix_bytes(entry.target(locations)?)?;
            if size > entry.record_bound {
                return Err(dir::Error::Capacity.into());
            }
            total
                .checked_add(size)
                .ok_or_else(|| TreePublishCause::from(ProtocolError::Overflow))
        })?;
        crate::resize(&mut self.prefixes, bytes, 0).map_err(|_| ProtocolError::Capacity)?;
        crate::resize(
            &mut self.placements,
            entries.len(),
            dir::Placement::default(),
        )
        .map_err(|_| ProtocolError::Capacity)?;
        let mut prefixes = self.prefixes.as_mut_slice();
        let mut prepared = Vec::new();
        prepared
            .try_reserve_exact(entries.len())
            .map_err(|_| ProtocolError::Capacity)?;
        for entry in entries {
            let target = entry.target(locations)?;
            let width = dir::PreparedEntry::prefix_bytes(target)?;
            if entry.metadata.archive_pending() {
                return Err(ProtocolError::NotReady.into());
            }
            let metadata = dir::PreparedMetadata::validate(
                entry.metadata.bytes(),
                &mut [],
                &mut md::NoCodec,
                md_limits,
            )?;
            if metadata.bytes().len() > entry.record_bound - width {
                return Err(dir::Error::Capacity.into());
            }
            let prefix = prefixes
                .split_off_mut(..width)
                .ok_or(ProtocolError::Capacity)?;
            prepared.push(dir::PreparedEntry::prepare(target, metadata, prefix)?);
        }
        let root =
            dir::PreparedMetadata::validate(root_metadata, &mut [], &mut md::NoCodec, md_limits)?;
        Ok(DirectoryPlan {
            root,
            entries: prepared,
            placements: &mut self.placements,
            options: dir::BuildOptions {
                max_output_bytes: limits.max_directory_extent,
                max_source_entries: limits.max_children,
                max_entries: limits.max_children,
                max_trials: limits.max_children,
                inclusion: dir::Inclusion::Full,
                allow_partial_metadata: false,
            },
        })
    }
}

/// Checked records that borrow the active workspace and the original metadata.
pub(crate) struct DirectoryPlan<'a> {
    root: dir::PreparedMetadata<'a>,
    entries: Vec<dir::PreparedEntry<'a>>,
    placements: &'a mut [dir::Placement],
    options: dir::BuildOptions,
}
impl DirectoryPlan<'_> {
    pub(crate) fn plan(&mut self) -> Result<dir::BuildPlan<'_>, TreePublishCause> {
        dir::plan(self.root, &self.entries, self.placements, self.options).map_err(Into::into)
    }
}
