use super::{
    Failure, Limits, Policy, extraction_limits, plan,
    selection::{Record, Selection},
};
use crate::{
    Control, Progress,
    extraction::{self, Context},
    tree::{MetadataBody, MetadataSlot},
};
use gnunet_extractor_host::Observation;
use gnunet_fs::metadata::Wire;
use gnunet_native::filesystem::{Directory, EntryInfo, FileIdentity, FileInfo, file_info};
use plan::tree::{MetadataSite, MetadataStorage, MetadataUpdate, SourceScan};
use std::{
    fs::File,
    io::{Read, Write},
    mem::size_of,
    path::{Path, PathBuf},
};

/// The final v2 container can include entries added after extraction. Recovery
/// uses the original content plan's bounds and the configured per-object cap.
pub(crate) struct ArchiveFormat(extraction::Policy);

impl ArchiveFormat {
    pub(crate) fn new(plan: plan::Limits, policy: extraction::Policy) -> Self {
        Self(extraction_limits(plan).publication_metadata(policy))
    }

    #[cfg(feature = "auto-share")]
    pub(crate) fn max_bytes(&self) -> usize {
        self.0.max_metadata_bytes
    }

    pub(crate) fn wire<'a>(&self, bytes: &'a [u8]) -> Result<Wire<'a>, plan::Error> {
        extraction::decoded(bytes, self.0)?
            .wire()
            .ok_or(plan::Error::Binding)
    }
}

/// Whether preparation returns the root's metadata bytes as well as its artifact.
#[derive(Clone, Copy, Debug, Default)]
pub enum RootMetadata {
    /// Return only descriptors for the synchronized metadata files.
    #[default]
    ArtifactOnly,
    /// Also return the uncompressed root metadata for a subsequent publication.
    RetainWire,
}

/// A validated metadata artifact synchronized inside the owned group.
#[derive(Debug)]
pub struct MetadataArtifact {
    /// Relative metadata-N name, without an alternate absolute path.
    pub name: PathBuf,
    /// Original tree-relative object (empty for the selected input itself).
    pub relative: PathBuf,
    /// Exact object CHK or signed LOC to which this metadata and KSK belong.
    pub target: Vec<u8>,
    /// Native provider observation, if selected; not a publication receipt.
    pub provider: Option<Observation>,
    bytes: usize,
    digest: [u8; 64],
}

impl MetadataArtifact {
    /// Serialized size of the official uncompressed v2 metadata.
    #[must_use]
    pub const fn wire_bytes(&self) -> usize {
        self.bytes
    }

    /// SHA-512 of the exact synchronized metadata bytes.
    #[must_use]
    pub const fn digest(&self) -> [u8; 64] {
        self.digest
    }
}

pub(super) struct ArchivedMetadata {
    pub(super) name: PathBuf,
    identity: FileIdentity,
    bytes: usize,
    digest: [u8; 64],
    provider: Option<Observation>,
    pub(super) query_terms: Vec<Vec<u8>>,
    pub(super) group_charge: usize,
}

fn ordinary(file: &File) -> Result<FileInfo, plan::Error> {
    match file_info(file)? {
        EntryInfo::File(info) => Ok(info),
        _ => Err(plan::Error::Binding),
    }
}

impl ArchivedMetadata {
    fn write(
        group: &Directory,
        name: PathBuf,
        wire: &[u8],
        pending: PendingMetadata,
    ) -> Result<Self, plan::Error> {
        let PendingMetadata {
            provider,
            query_terms,
            group_charge,
        } = pending;
        let mut file = group.create_private_file(name.as_os_str())?;
        file.write_all(wire)?;
        file.sync_all()?;
        let original = ordinary(&file)?;
        if original.bytes != wire.len() as u64 {
            return Err(plan::Error::Binding);
        }
        let digest = gnunet_crypto::hash512(wire);
        Ok(Self {
            name,
            identity: original.identity,
            provider,
            bytes: wire.len(),
            digest,
            query_terms,
            group_charge,
        })
    }

    /// Recover the exact bytes from the owned group without retaining a file
    /// descriptor or a body buffer for each archived object.
    pub(super) fn read(&self, group: &Directory, output: &mut Vec<u8>) -> Result<(), plan::Error> {
        let mut file = group.open_file(self.name.as_os_str())?;
        let before = ordinary(&file)?;
        if before.identity != self.identity || before.bytes != self.bytes as u64 {
            return Err(plan::Error::Binding);
        }
        crate::resize(output, self.bytes, 0)?;
        file.read_exact(output)?;
        if gnunet_crypto::hash512(output) != self.digest
            || ordinary(&file)? != before
            || !group.same_file(self.name.as_os_str(), &file)?
        {
            return Err(plan::Error::Binding);
        }
        Ok(())
    }

    pub(super) fn bind(
        self,
        relative: &Path,
        target: Vec<u8>,
    ) -> Result<MetadataArtifact, Failure> {
        let relative = crate::input::owned_path(relative).map_err(plan::Error::from)?;
        Ok(MetadataArtifact {
            name: self.name,
            relative,
            target,
            provider: self.provider,
            bytes: self.bytes,
            digest: self.digest,
        })
    }
}

struct PendingMetadata {
    provider: Option<Observation>,
    query_terms: Vec<Vec<u8>>,
    group_charge: usize,
}

/// The walker owns the wire bytes. The store tracks unfinished objects on a
/// stack and appends synchronized descriptors in content postorder.
pub(super) struct MetadataStore<'a, C> {
    selected: Selection<'a, C>,
    context: &'a Context<C>,
    group: &'a Directory,
    pending: Vec<PendingMetadata>,
    archived: Vec<ArchivedMetadata>,
    admitted: usize,
    total_limit: usize,
    object_limit: usize,
}

impl<'a, C: FnMut(Progress) -> Control> MetadataStore<'a, C> {
    pub(super) fn new(
        selected: Selection<'a, C>,
        policy: Policy,
        limits: Limits,
        context: &'a Context<C>,
        group: &'a Directory,
    ) -> Self {
        Self {
            selected,
            context,
            group,
            pending: Vec::new(),
            archived: Vec::new(),
            admitted: 0,
            total_limit: limits
                .plan
                .max_plan_bytes
                .min(policy.max_group_plan_bytes)
                .min(policy.metadata.max_retained_bytes),
            object_limit: usize::try_from(limits.plan.tree.max_entries)
                .unwrap_or(usize::MAX)
                .saturating_add(1),
        }
    }

    fn store(
        &mut self,
        value: extraction::ExtractedObject,
    ) -> Result<MetadataBody<Vec<u8>>, plan::Error> {
        if self.pending.len().saturating_add(self.archived.len()) >= self.object_limit {
            return Err(plan::Error::Limit);
        }
        let slot = MetadataSlot::from_index(self.pending.len()).ok_or(plan::Error::Limit)?;
        let group_charge = value.keyword_bytes()?;
        let extraction::ExtractedObject {
            metadata: wire,
            provider,
            keywords: query_terms,
            ..
        } = value;
        let content_bytes = wire
            .capacity()
            .checked_add(group_charge)
            .ok_or(plan::Error::Limit)?;
        // Keep a whole-archive byte bound even though finished bodies leave RAM.
        let admitted = self
            .admitted
            .checked_add(content_bytes)
            .and_then(|n| n.checked_add(size_of::<ArchivedMetadata>()))
            .filter(|n| *n <= self.total_limit)
            .ok_or(plan::Error::Limit)?;
        self.pending
            .try_reserve(1)
            .map_err(|_| plan::Error::Limit)?;
        self.context.budget.borrow_mut().add(group_charge)?;
        self.pending.push(PendingMetadata {
            provider,
            query_terms,
            group_charge,
        });
        self.admitted = admitted;
        Ok(MetadataBody::pending(wire, slot))
    }

    pub(super) fn completed(&mut self, count: usize) -> Result<Vec<ArchivedMetadata>, plan::Error> {
        if !self.pending.is_empty() || count != self.archived.len() {
            return Err(plan::Error::Binding);
        }
        self.selected.complete()?;
        Ok(std::mem::take(&mut self.archived))
    }

    pub(super) fn prepare_body(
        &mut self,
        source: &File,
        relative: &Path,
        site: MetadataSite,
        max_bytes: usize,
    ) -> Result<MetadataBody<Vec<u8>>, plan::Error> {
        match self.selected.take(source, relative, site, max_bytes)? {
            Record::Object(value) => self.store(value),
            Record::Member(wire) => Ok(MetadataBody::local(wire)),
        }
    }
}

impl<C: FnMut(Progress) -> Control> MetadataStorage for MetadataStore<'_, C> {
    fn source_scan(&self, limits: plan::Limits) -> Result<Option<SourceScan>, plan::Error> {
        self.selected.source_scan(limits)
    }

    fn prepare_metadata(
        &mut self,
        source: &File,
        relative: &Path,
        site: MetadataSite,
        _base: &[u8],
        max_bytes: usize,
    ) -> Result<MetadataUpdate, plan::Error> {
        self.prepare_body(source, relative, site, max_bytes)
            .map(MetadataUpdate::Replace)
    }

    fn archive(&mut self, body: &mut MetadataBody<impl AsRef<[u8]>>) -> Result<(), plan::Error> {
        body.finish_archive(|slot, wire| {
            if self.pending.len().checked_sub(1) != Some(slot.index()) {
                return Err(plan::Error::Binding);
            }
            self.context.check()?;
            self.archived
                .try_reserve(1)
                .map_err(|_| plan::Error::Limit)?;
            let name = PathBuf::from(format!("metadata-{}", self.archived.len()));
            let pending = self.pending.pop().ok_or(plan::Error::Binding)?;
            let archived = ArchivedMetadata::write(self.group, name, wire, pending)?;
            self.context.check()?;
            self.archived.push(archived);
            Ok(())
        })
    }
}
