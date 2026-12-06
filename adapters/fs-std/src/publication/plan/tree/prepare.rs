//! Descriptor-anchored postorder preparation using the shared native tree arenas.
use super::super::{Artifact, Error, Limits, Plan, Put, file, indexed};
use super::{
    Event, MeasuredObject, MetadataProvider, MetadataSite, MetadataStorage, MetadataUpdate,
    Observer, OriginalMetadata, ProgressCadence, Source, TreeObject, TreePlan, emit, inline,
};
use crate::input_tree::{
    self as source, FrameSource, InputDir, Kind, SourceError, Stamp, TreeFingerprint,
};
use crate::payload::payload_bytes_wide;
use crate::tree::{
    self, DirectoryWorkspace, Frame, Ledger, MetadataBody, ParentEntry, add_u64, add_usize,
    chk_record_bound, compact_metadata, metadata, metadata_limits,
};
use crate::{Buffers, Control, Progress, Repository, TreeBudget, TreeError};
use gnunet_fs::{Content, Location, Uri, content::Layout, directory as dir, metadata as md};
use gnunet_types::Error as ProtocolError;
use std::{
    fs,
    io::Seek,
    mem::size_of,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    time::Instant,
};

pub(in crate::publication) struct Locations<'a> {
    signer: &'a mut dyn FnMut(Content) -> Result<Option<Location>, Error>,
    pub(in crate::publication) values: Vec<(usize, Location)>,
}

impl<'a> Locations<'a> {
    #[cfg(any(feature = "extraction", test))]
    pub(in crate::publication) fn new(
        signer: &'a mut dyn FnMut(Content) -> Result<Option<Location>, Error>,
    ) -> Self {
        Self {
            signer,
            values: Vec::new(),
        }
    }

    pub(in crate::publication) fn sign(
        &mut self,
        ordinal: usize,
        content: Content,
    ) -> Result<Option<NonZeroUsize>, Error> {
        let Some(location) = (self.signer)(content)? else {
            return Ok(None);
        };
        if location.content() != content {
            return Err(Error::Binding);
        }
        self.values.try_reserve(1).map_err(|_| Error::Limit)?;
        self.values.push((ordinal, location));
        Ok(NonZeroUsize::new(self.values.len()))
    }
}

fn source_error(error: SourceError) -> Error {
    TreeError::Source(error).into()
}
fn checked_metadata(
    bytes: Vec<u8>,
    limit: usize,
    directory: bool,
    filename: Option<&[u8]>,
) -> Result<md::OwnedUncompressed, Error> {
    if bytes.len() > limit {
        return Err(md::Error::Limit.into());
    }
    let wire = md::OwnedUncompressed::validate(compact_metadata(bytes)?, metadata_limits(limit))?
        .ok_or(Error::Binding)?;
    let metadata = wire.metadata();
    if (dir::claims_directory(metadata.items()) == Some(true)) != directory
        || filename.is_some_and(|name| match dir::member_filename(metadata.items()) {
            Some(metadata_name) => metadata_name != name,
            None => !directory,
        })
    {
        return Err(Error::Binding);
    }
    Ok(wire)
}
fn composed(before: Progress, now: Progress) -> Result<Progress, Error> {
    Ok(Progress {
        plaintext_bytes: before
            .plaintext_bytes
            .checked_add(now.plaintext_bytes)
            .ok_or(ProtocolError::Overflow)?,
        blocks: before
            .blocks
            .checked_add(now.blocks)
            .ok_or(ProtocolError::Overflow)?,
        encoded_bytes: before
            .encoded_bytes
            .checked_add(now.encoded_bytes)
            .ok_or(ProtocolError::Overflow)?,
    })
}
struct PreparedFrame {
    frame: Frame,
    root_metadata: MetadataUpdate<md::OwnedUncompressed>,
    progress: Option<DirectoryProgress>,
}

struct DirectoryProgress {
    total: u64,
    initial: u64,
    started: Instant,
}

struct DirectorySize {
    stamp: Stamp,
    total: u64,
}

/// Initial descriptor observations used for cumulative directory progress and
/// the final tree comparison. A provider that already walked the sources can
/// produce the same summary without reopening every child to count its bytes.
pub(in crate::publication) struct SourceScan {
    hash: [u8; 64],
    sizes: Vec<DirectorySize>,
}

#[cfg(feature = "extraction")]
impl SourceScan {
    pub(in crate::publication) fn from_preorder<'a>(
        objects: impl Iterator<Item = (&'a Path, Stamp)>,
        limits: Limits,
        mut check: impl FnMut() -> Result<(), Error>,
    ) -> Result<Self, Error> {
        let mut hash = TreeFingerprint::new();
        let mut sizes = Vec::new();
        let mut open: Vec<(usize, u64)> = Vec::new();
        let mut total = 0u64;
        for (path, stamp) in objects {
            check()?;
            hash.record(path, stamp);
            let depth = path.components().count();
            if depth > limits.tree.max_depth || depth > open.len() {
                return Err(Error::Binding);
            }
            while open.len() > depth {
                let (index, start) = open.pop().ok_or(Error::Binding)?;
                let size: &mut DirectorySize = sizes.get_mut(index).ok_or(Error::Binding)?;
                size.total = total - start;
            }
            match stamp.kind {
                Kind::Directory => {
                    if sizes.len() >= limits.max_plan_bytes / size_of::<DirectorySize>() {
                        return Err(Error::Limit);
                    }
                    open.try_reserve(1).map_err(|_| Error::Limit)?;
                    open.push((sizes.len(), total));
                    sizes.try_reserve(1).map_err(|_| Error::Limit)?;
                    sizes.push(DirectorySize { stamp, total: 0 });
                }
                Kind::File => {
                    total = add_u64(
                        total,
                        stamp.bytes,
                        limits.tree.max_file_bytes,
                        TreeBudget::FileBytes,
                    )?
                }
            }
        }
        for (index, start) in open {
            sizes[index].total = total - start;
        }
        Ok(Self {
            hash: hash.finish(),
            sizes,
        })
    }
}

struct EncoderProgress<'a> {
    path: &'a Path,
    total: u64,
    initial: u64,
    ancestors: &'a [PreparedFrame],
    cadence: ProgressCadence,
}

impl EncoderProgress<'_> {
    fn report(&mut self, observer: &mut Observer<'_>, completed: u64) -> Result<(), Error> {
        if observer.is_none() {
            return Ok(());
        }
        let Some(now) = self.cadence.observe(completed, self.total) else {
            return Ok(());
        };
        emit(
            observer,
            Event::Encoding {
                relative: self.path,
                completed,
                total: self.total,
                elapsed: now.duration_since(self.cadence.started),
            },
        )?;
        if completed == 0 {
            return Ok(());
        }
        for frame in self.ancestors.iter().rev() {
            let directory = frame.progress.as_ref().ok_or(Error::Binding)?;
            let aggregate = self
                .initial
                .checked_add(completed)
                .and_then(|n| n.checked_sub(directory.initial))
                .filter(|n| *n <= directory.total)
                .ok_or_else(|| source_error(SourceError::Changed))?;
            emit(
                observer,
                Event::Encoding {
                    relative: &frame.path,
                    completed: aggregate,
                    total: directory.total,
                    elapsed: now.duration_since(directory.started),
                },
            )?;
        }
        Ok(())
    }
}
impl std::ops::Deref for PreparedFrame {
    type Target = Frame;
    fn deref(&self) -> &Frame {
        &self.frame
    }
}
impl std::ops::DerefMut for PreparedFrame {
    fn deref_mut(&mut self) -> &mut Frame {
        &mut self.frame
    }
}
struct Prepare<'limits, 'observer, C> {
    limits: &'limits Limits,
    ledger: Ledger<'limits>,
    progress: Progress,
    control: C,
    root_path: Option<PathBuf>,
    root_stamp: Stamp,
    plan_bytes: usize,
    observer: Observer<'observer>,
    inline: inline::Scratch,
}

struct Retained<'run, 'sign> {
    repo: &'run mut Repository,
    locations: Option<&'run mut Locations<'sign>>,
    objects: Vec<TreeObject>,
    puts: Vec<Put>,
    sources: Vec<indexed::Source>,
}

enum Destination<'pass, 'run, 'sign> {
    Retained(&'pass mut Retained<'run, 'sign>),
    Measured(&'pass mut Vec<MeasuredObject>),
}

impl Destination<'_, '_, '_> {
    fn put_count(&self) -> usize {
        match self {
            Self::Retained(retained) => retained.puts.len(),
            Self::Measured(_) => 0,
        }
    }

    fn sign_latest(&mut self, content: Content) -> Result<Option<NonZeroUsize>, Error> {
        let retained = match self {
            Self::Retained(retained) => retained,
            Self::Measured(_) => return Ok(None),
        };
        if let Some(locations) = retained.locations.as_deref_mut() {
            let ordinal = retained
                .objects
                .len()
                .checked_sub(1)
                .ok_or(Error::Binding)?;
            return locations.sign(ordinal, content);
        }
        Ok(None)
    }

    fn locations(&self) -> &[(usize, Location)] {
        match self {
            Self::Retained(retained) => retained
                .locations
                .as_ref()
                .map_or(&[], |owner| owner.values.as_slice()),
            Self::Measured(_) => &[],
        }
    }
}

impl<C: FnMut(Progress) -> Control> Prepare<'_, '_, C> {
    fn check(&mut self) -> Result<(), Error> {
        if (self.control)(self.progress) == Control::Cancel {
            return Err(crate::Error::Cancelled.into());
        }
        Ok(())
    }
    fn named_root_stable(&self, input: &InputDir) -> Result<(), Error> {
        if let Some(path) = &self.root_path {
            let named = InputDir::open(path).map_err(source_error)?;
            if source::stamp(named.descriptor()).map_err(source_error)? != self.root_stamp
                || source::stamp(input.descriptor()).map_err(source_error)? != self.root_stamp
            {
                return Err(source_error(SourceError::Changed));
            }
        }
        Ok(())
    }
    fn frame(
        &mut self,
        metadata: &mut impl MetadataStorage,
        base: md::Wire<'_>,
        file: std::fs::File,
        path: PathBuf,
        parent: Option<ParentEntry>,
    ) -> Result<PreparedFrame, Error> {
        let limit = self.limits.tree.max_metadata_bytes;
        let root_metadata = match metadata.prepare_metadata(
            &file,
            &path,
            MetadataSite::DirectoryHeader,
            base.bytes(),
            limit,
        )? {
            MetadataUpdate::Preserve => MetadataUpdate::Preserve,
            MetadataUpdate::Replace(body) => MetadataUpdate::Replace(
                body.try_map(|bytes| checked_metadata(bytes, limit, true, None))?,
            ),
        };
        let frame = tree::frame(
            file,
            path,
            parent,
            &mut self.ledger,
            root_metadata.wire(base),
        )?;
        Ok(PreparedFrame {
            frame,
            root_metadata,
            progress: None,
        })
    }
    fn entry_metadata(
        &mut self,
        metadata: &mut impl MetadataStorage,
        frame: &mut Frame,
        index: usize,
        source: &std::fs::File,
        relative: &Path,
        directory: bool,
    ) -> Result<(), Error> {
        let entry = frame.entries.get_mut(index).ok_or(Error::Binding)?;
        let base = entry.metadata.bytes();
        let MetadataUpdate::Replace(body) = metadata.prepare_metadata(
            source,
            relative,
            if directory {
                MetadataSite::DirectoryMember
            } else {
                MetadataSite::File
            },
            base,
            self.limits.tree.max_metadata_bytes,
        )?
        else {
            return Ok(());
        };
        let cap = self.limits.tree;
        let name = relative
            .file_name()
            .map(crate::input_tree::protocol_name)
            .transpose()
            .map_err(source_error)?;
        let body =
            body.try_map(|bytes| checked_metadata(bytes, cap.max_metadata_bytes, directory, name))?;
        let bytes = body.bytes();
        // Identical bytes can transfer ownership without charging replacement work.
        if bytes == base {
            entry.metadata = body;
            return Ok(());
        }
        let old_metadata = base.len();
        let old_record = entry.record_bound;
        let length = chk_record_bound(bytes.len())?;
        if length > cap.max_record_bytes {
            return Err(Error::Limit);
        }
        let metadata_bytes = frame
            .metadata_bytes
            .checked_sub(old_metadata)
            .and_then(|n| n.checked_add(bytes.len()))
            .ok_or(Error::Limit)?;
        let record_bytes = frame
            .record_bytes
            .checked_sub(old_record)
            .and_then(|n| n.checked_add(length))
            .ok_or(Error::Limit)?;
        let retained_metadata = self
            .ledger
            .metadata
            .checked_sub(old_metadata)
            .and_then(|n| n.checked_add(bytes.len()))
            .filter(|n| *n <= cap.max_retained_metadata_bytes)
            .ok_or(Error::Limit)?;
        let retained_records = self
            .ledger
            .records
            .checked_sub(old_record)
            .and_then(|n| n.checked_add(length))
            .filter(|n| *n <= cap.max_retained_record_bytes)
            .ok_or(Error::Limit)?;
        let total_metadata = add_u64(
            self.ledger.total_metadata,
            u64::try_from(bytes.len()).map_err(|_| Error::Limit)?,
            cap.max_total_metadata_bytes,
            TreeBudget::Metadata,
        )?;
        let total_records = add_u64(
            self.ledger.total_records,
            u64::try_from(length).map_err(|_| Error::Limit)?,
            cap.max_total_record_bytes,
            TreeBudget::Records,
        )?;
        entry.metadata = body;
        entry.record_bound = length;
        frame.metadata_bytes = metadata_bytes;
        frame.record_bytes = record_bytes;
        self.ledger.metadata = retained_metadata;
        self.ledger.records = retained_records;
        self.ledger.total_metadata = total_metadata;
        self.ledger.total_records = total_records;
        Ok(())
    }
    fn admit(
        &mut self,
        size: u64,
        directory: bool,
        destination: &Destination<'_, '_, '_>,
    ) -> Result<(), Error> {
        let t = self.limits.tree;
        let encoded = Layout::new(size).encoded_tree_bytes();
        if size > self.limits.file.max_file_bytes || encoded > self.limits.file.max_encoded_bytes {
            return Err(TreeError::Limit(TreeBudget::EncodedBytes).into());
        }
        let file_bytes = if directory {
            self.ledger.file_bytes
        } else {
            add_u64(
                self.ledger.file_bytes,
                size,
                t.max_file_bytes,
                TreeBudget::FileBytes,
            )?
        };
        let directory_bytes = if directory {
            add_u64(
                self.ledger.directory_bytes,
                size,
                t.max_directory_bytes,
                TreeBudget::DirectoryBytes,
            )?
        } else {
            self.ledger.directory_bytes
        };
        let encoded_bytes = self
            .ledger
            .encoded_bytes
            .checked_add(encoded)
            .filter(|v| *v <= t.max_encoded_bytes)
            .ok_or(TreeError::Limit(TreeBudget::EncodedBytes))?;
        if matches!(destination, Destination::Retained(_)) {
            let stored =
                payload_bytes_wide(Layout::new(size), !directory && self.root_path.is_some())?;
            self.ledger.stored_bytes = self
                .ledger
                .stored_bytes
                .checked_add(stored)
                .filter(|v| *v <= t.max_stored_bytes && *v <= self.limits.max_stored_bytes)
                .ok_or(TreeError::Limit(TreeBudget::StoredBytes))?;
        }
        self.ledger.file_bytes = file_bytes;
        self.ledger.directory_bytes = directory_bytes;
        self.ledger.encoded_bytes = encoded_bytes;
        Ok(())
    }

    fn bind_child(
        &mut self,
        frame: &mut Frame,
        index: usize,
        content: Content,
        source: inline::Source<'_, '_>,
        destination: &mut Destination<'_, '_, '_>,
        buffers: &mut Buffers,
    ) -> Result<(), Error> {
        self.check()?;
        let entry = frame.entries.get_mut(index).ok_or(Error::Binding)?;
        let slot = destination.sign_latest(content)?;
        let target = slot.map_or_else(
            || content.uri(),
            |slot| Uri::Location(destination.locations()[slot.get() - 1].1),
        );
        let prefix = dir::PreparedEntry::prefix_bytes(target).map_err(TreeError::from)?;
        let mut metadata_len = entry.metadata.bytes().len();
        let limits = self.limits.tree;
        let remaining = |retained: usize, used: usize, total: u64, consumed: u64| {
            retained
                .saturating_sub(used)
                .min(usize::try_from(total.saturating_sub(consumed)).unwrap_or(usize::MAX))
        };
        let record_limit = limits
            .max_record_bytes
            .min(entry.record_bound.saturating_add(remaining(
                limits.max_retained_record_bytes,
                self.ledger.records,
                limits.max_total_record_bytes,
                self.ledger.total_records,
            )));
        let metadata_limit = limits
            .max_metadata_bytes
            .min(metadata_len.saturating_add(remaining(
                limits.max_retained_metadata_bytes,
                self.ledger.metadata,
                limits.max_total_metadata_bytes,
                self.ledger.total_metadata,
            )))
            .min(record_limit.saturating_sub(prefix));
        if metadata_len > metadata_limit {
            return Err(TreeError::Limit(TreeBudget::Records).into());
        }
        let inline = self.inline.metadata(
            source,
            target,
            entry.metadata.checked(),
            metadata_limit,
            buffers,
        )?;
        self.check()?;
        if let Some(metadata) = inline {
            let extra = metadata
                .as_ref()
                .len()
                .checked_sub(metadata_len)
                .ok_or(Error::Binding)?;
            self.ledger.metadata += extra;
            self.ledger.total_metadata += u64::try_from(extra).map_err(|_| Error::Limit)?;
            frame.metadata_bytes += extra;
            metadata_len = metadata.as_ref().len();
            entry.metadata = MetadataBody::local(metadata);
        }
        let needed = prefix.checked_add(metadata_len).ok_or(Error::Limit)?;
        if needed > entry.record_bound {
            let extra = needed - entry.record_bound;
            entry.record_bound = needed;
            self.ledger.records += extra;
            self.ledger.total_records += u64::try_from(extra).map_err(|_| Error::Limit)?;
            frame.record_bytes += extra;
        }
        entry.location = slot;
        entry.content = Some(content);
        Ok(())
    }

    fn measured(
        &mut self,
        objects: &mut Vec<MeasuredObject>,
        path: &Path,
        content: Content,
        progress: Progress,
    ) -> Result<(), Error> {
        let relative = crate::input::owned_path(path)?;
        let bytes = size_of::<MeasuredObject>()
            .checked_add(relative.capacity())
            .ok_or(Error::Limit)?;
        self.plan_bytes = self
            .plan_bytes
            .checked_add(bytes)
            .filter(|bytes| *bytes <= self.limits.max_plan_bytes)
            .ok_or(Error::Limit)?;
        self.progress = composed(self.progress, progress)?;
        objects.try_reserve(1).map_err(|_| Error::Limit)?;
        objects.push(MeasuredObject { relative, content });
        Ok(())
    }
    fn local_limits(&self, destination: &Destination<'_, '_, '_>) -> Result<Limits, Error> {
        let mut limits = *self.limits;
        limits.max_puts = limits
            .max_puts
            .checked_sub(destination.put_count())
            .ok_or(Error::Limit)?;
        limits.max_plan_bytes = limits
            .max_plan_bytes
            .checked_sub(self.plan_bytes)
            .ok_or(Error::Limit)?;
        // The exact global actual payload budget was admitted before preparing
        // this object. Its own bound remains the same immutable caller policy.
        Ok(limits)
    }
    fn append(
        &mut self,
        retained: &mut Retained<'_, '_>,
        path: &Path,
        directory: bool,
        content: Content,
        puts: Vec<Put>,
        source: Option<indexed::Source>,
    ) -> Result<(), Error> {
        let path = crate::input_tree::protocol_path(path).map_err(source_error)?;
        let extra = path
            .capacity()
            .checked_add(size_of::<TreeObject>())
            .and_then(|v| v.checked_add(puts.len().checked_mul(size_of::<Put>())?))
            .ok_or(Error::Limit)?;
        let source_bytes = source.as_ref().map_or(0, |s| {
            size_of::<indexed::Source>().saturating_add(s.path.as_os_str().len())
        });
        let next_bytes = self
            .plan_bytes
            .checked_add(extra)
            .and_then(|v| v.checked_add(source_bytes))
            .filter(|v| *v <= self.limits.max_plan_bytes)
            .ok_or(Error::Limit)?;
        let first_put = retained.puts.len();
        let put_count = puts.len();
        let next_puts = first_put
            .checked_add(put_count)
            .filter(|v| *v <= self.limits.max_puts)
            .ok_or(Error::Limit)?;
        retained.objects.try_reserve(1).map_err(|_| Error::Limit)?;
        retained
            .puts
            .try_reserve(put_count)
            .map_err(|_| Error::Limit)?;
        let indexed = if let Some(source) = source {
            retained.sources.try_reserve(1).map_err(|_| Error::Limit)?;
            let slot = retained.sources.len();
            retained.sources.push(source);
            Some(slot)
        } else {
            None
        };
        retained.objects.push(TreeObject {
            path,
            content,
            directory,
            first_put,
            put_count,
            indexed,
        });
        retained.puts.extend(puts);
        debug_assert_eq!(retained.puts.len(), next_puts);
        self.plan_bytes = next_bytes;
        self.progress = composed(
            self.progress,
            Progress {
                plaintext_bytes: content.size,
                blocks: u64::try_from(put_count).map_err(|_| Error::Limit)?,
                encoded_bytes: Layout::new(content.size).encoded_tree_bytes(),
            },
        )?;
        Ok(())
    }
    fn file(
        &mut self,
        destination: &mut Destination<'_, '_, '_>,
        input: &mut std::fs::File,
        path: &Path,
        admitted_size: u64,
        buffers: &mut Buffers,
        ancestors: &[PreparedFrame],
    ) -> Result<Content, Error> {
        // The captured source may grow after global admission. Refuse that
        // growth before preparation can spool beyond the admitted object work.
        let mut limits = self.local_limits(destination)?;
        limits.file.max_file_bytes = limits.file.max_file_bytes.min(admitted_size);
        limits.file.max_encoded_bytes = limits
            .file
            .max_encoded_bytes
            .min(Layout::new(admitted_size).encoded_tree_bytes());
        let before = self.progress;
        let control = &mut self.control;
        let mut encoder = EncoderProgress {
            path,
            total: admitted_size,
            initial: self
                .ledger
                .file_bytes
                .checked_sub(admitted_size)
                .ok_or(Error::Binding)?,
            ancestors,
            cadence: ProgressCadence::new(),
        };
        let observer = &mut self.observer;
        let mut progress_error = None;
        let mut report = |now: Progress| match encoder
            .report(observer, now.plaintext_bytes)
            .and_then(|()| composed(before, now))
        {
            Ok(now) => control(now),
            Err(error) => {
                progress_error = Some(error);
                Control::Cancel
            }
        };
        let retained = match destination {
            Destination::Retained(retained) => retained,
            Destination::Measured(objects) => {
                input.rewind()?;
                let result = buffers.measure(input, admitted_size, limits.file, &mut report);
                if let Some(error) = progress_error {
                    return Err(error);
                }
                let (content, progress) = result?;
                self.measured(objects, path, content, progress)?;
                return Ok(content);
            }
        };
        limits.max_stored_bytes = limits.max_stored_bytes.min(payload_bytes_wide(
            Layout::new(admitted_size),
            self.root_path.is_some(),
        )?);
        let prepared = if let Some(root) = &self.root_path {
            let result = indexed::prepare(
                retained.repo,
                input,
                &root.join(path),
                buffers,
                limits,
                &mut report,
            );
            if let Some(error) = progress_error {
                return Err(error);
            }
            let done = result?;
            (done.content, done.puts, Some(done.source))
        } else {
            let result = file::prepare_file(retained.repo, input, buffers, limits, &mut report);
            if let Some(error) = progress_error {
                return Err(error);
            }
            let plan = result?;
            let Artifact::File(content) = plan.artifact else {
                return Err(Error::Binding);
            };
            (content, plan.puts, None)
        };
        self.append(retained, path, false, prepared.0, prepared.1, prepared.2)?;
        Ok(prepared.0)
    }
    fn directory(
        &mut self,
        destination: &mut Destination<'_, '_, '_>,
        plan: &dir::BuildPlan<'_>,
        path: &Path,
        buffers: &mut Buffers,
    ) -> Result<Content, Error> {
        let limits = self.local_limits(destination)?;
        let before = self.progress;
        let control = &mut self.control;
        let mut encoder = EncoderProgress {
            path,
            total: plan.report().wire_bytes,
            initial: 0,
            ancestors: &[],
            cadence: ProgressCadence::new(),
        };
        let observer = &mut self.observer;
        let mut progress_error = None;
        let mut report = |now: Progress| match encoder
            .report(observer, now.plaintext_bytes)
            .and_then(|()| composed(before, now))
        {
            Ok(now) => control(now),
            Err(error) => {
                progress_error = Some(error);
                Control::Cancel
            }
        };
        let retained = match destination {
            Destination::Retained(retained) => retained,
            Destination::Measured(objects) => {
                let result = buffers.measure_directory(plan, limits.file, &mut report);
                if let Some(error) = progress_error {
                    return Err(error);
                }
                let (content, progress) = result?;
                self.measured(objects, path, content, progress)?;
                return Ok(content);
            }
        };
        let nodes = file::file_budget(plan.report().wire_bytes, limits)?.0;
        let mut rows = Vec::new();
        rows.try_reserve_exact(nodes).map_err(|_| Error::Limit)?;
        let (done, rows) = {
            let mut sink = file::Sink {
                repo: retained.repo,
                rows,
            };
            let result = buffers.publish_directory(plan, &mut sink, limits.file, report);
            if let Some(error) = progress_error {
                return Err(error);
            }
            (result?, sink.rows)
        };
        file::validate_puts(&rows, done.content, limits)?;
        self.append(retained, path, true, done.content, rows, None)?;
        Ok(done.content)
    }
    fn scan_source(
        &mut self,
        input: &InputDir,
        report: bool,
    ) -> Result<([u8; 64], Vec<DirectorySize>), Error> {
        struct Verify {
            source: FrameSource,
            next: usize,
            path: PathBuf,
            slot: usize,
            total: u64,
        }
        self.check()?;
        let limits = self.limits.tree;
        let root = FrameSource::scan(
            input
                .descriptor()
                .try_clone()
                .map_err(SourceError::from)
                .map_err(source_error)?,
            limits.max_children,
            limits.max_name_bytes,
            limits.max_retained_name_bytes,
        )
        .map_err(source_error)?;
        let mut names = root.names_bytes;
        let mut entries = root.names.len() as u64;
        if entries > limits.max_entries {
            return Err(TreeError::Limit(TreeBudget::Entries).into());
        }
        let mut hash = TreeFingerprint::new();
        hash.record(Path::new(""), root.stamp);
        let mut frames = Vec::new();
        let mut sizes = Vec::new();
        if report {
            emit(
                &mut self.observer,
                Event::Scanning {
                    relative: Path::new(""),
                    directory: true,
                },
            )?;
        }
        frames
            .try_reserve(limits.max_depth.saturating_add(1))
            .map_err(|_| Error::Limit)?;
        frames.push(Verify {
            source: root,
            next: 0,
            path: PathBuf::new(),
            slot: 0,
            total: 0,
        });
        if report {
            sizes.try_reserve(1).map_err(|_| Error::Limit)?;
            sizes.push(DirectorySize {
                stamp: frames[0].source.stamp,
                total: 0,
            });
        }
        while !frames.is_empty() {
            self.check()?;
            let last = frames.len() - 1;
            if frames[last].next == frames[last].source.names.len() {
                frames[last].source.verify().map_err(source_error)?;
                let done = frames.pop().ok_or(Error::Binding)?;
                names -= done.source.names_bytes;
                if report {
                    sizes.get_mut(done.slot).ok_or(Error::Binding)?.total = done.total;
                    if let Some(parent) = frames.last_mut() {
                        parent.total = add_u64(
                            parent.total,
                            done.total,
                            limits.max_file_bytes,
                            TreeBudget::FileBytes,
                        )?;
                    }
                }
                continue;
            }
            let index = frames[last].next;
            frames[last].next += 1;
            let name = &frames[last].source.names[index];
            let child = frames[last].path.join(&name.native);
            if child.as_os_str().as_encoded_bytes().len() > limits.max_path_bytes {
                return Err(TreeError::Limit(TreeBudget::Path).into());
            }
            if frames.len() > limits.max_depth {
                return Err(TreeError::Limit(TreeBudget::Depth).into());
            }
            let kind = name.kind;
            let expected_stamp = name.stamp;
            let file = frames[last].source.open(index).map_err(source_error)?;
            if report {
                emit(
                    &mut self.observer,
                    Event::Scanning {
                        relative: &child,
                        directory: kind == Kind::Directory,
                    },
                )?;
            }
            if kind == Kind::Directory {
                let source = FrameSource::scan(
                    file,
                    limits.max_children,
                    limits.max_name_bytes,
                    limits.max_retained_name_bytes.saturating_sub(names),
                )
                .map_err(source_error)?;
                if source.stamp != expected_stamp {
                    return Err(source_error(SourceError::Changed));
                }
                names = add_usize(
                    names,
                    source.names_bytes,
                    limits.max_retained_name_bytes,
                    TreeBudget::Path,
                )?;
                entries = add_u64(
                    entries,
                    source.names.len() as u64,
                    limits.max_entries,
                    TreeBudget::Entries,
                )?;
                hash.record(&child, source.stamp);
                let slot = sizes.len();
                if report {
                    if slot >= self.limits.max_plan_bytes / size_of::<DirectorySize>() {
                        return Err(Error::Limit);
                    }
                    sizes.try_reserve(1).map_err(|_| Error::Limit)?;
                    sizes.push(DirectorySize {
                        stamp: source.stamp,
                        total: 0,
                    });
                }
                frames.push(Verify {
                    source,
                    next: 0,
                    path: child,
                    slot,
                    total: 0,
                });
            } else {
                hash.record(&child, expected_stamp);
                if report {
                    frames[last].total = add_u64(
                        frames[last].total,
                        expected_stamp.bytes,
                        limits.max_file_bytes,
                        TreeBudget::FileBytes,
                    )?;
                }
            }
        }
        Ok((hash.finish(), sizes))
    }
}

fn begin_directory(
    frame: &mut PreparedFrame,
    sizes: &mut impl Iterator<Item = DirectorySize>,
    initial: u64,
) -> Result<(), Error> {
    let size = sizes
        .next()
        .ok_or_else(|| source_error(SourceError::Changed))?;
    if size.stamp != frame.source.stamp {
        return Err(source_error(SourceError::Changed));
    }
    frame.progress = Some(DirectoryProgress {
        total: size.total,
        initial,
        started: Instant::now(),
    });
    Ok(())
}

/// Stream a native tree into immutable full or indexed prepared payloads.
/// Every directory remains a full directory object. Final source observations
/// must still match the original descriptor tree.
pub fn prepare_tree(
    repo: &mut Repository,
    source: Source<'_>,
    buffers: &mut Buffers,
    limits: Limits,
    control: impl FnMut(Progress) -> Control,
) -> Result<(TreePlan, Vec<Put>), Error> {
    prepare_tree_with_storage(
        repo,
        source,
        buffers,
        limits,
        &mut OriginalMetadata,
        control,
    )
}
/// Prepare the same complete tree with real per-object metadata. Original
/// descriptor/source checks, postorder PUTs and global bounds remain mandatory.
pub fn prepare_tree_with_metadata(
    repo: &mut Repository,
    source: Source<'_>,
    buffers: &mut Buffers,
    limits: Limits,
    metadata_provider: &mut impl MetadataProvider,
    control: impl FnMut(Progress) -> Control,
) -> Result<(TreePlan, Vec<Put>), Error> {
    prepare_tree_with_storage(repo, source, buffers, limits, metadata_provider, control)
}

pub(in crate::publication) fn prepare_tree_with_storage(
    repo: &mut Repository,
    source: Source<'_>,
    buffers: &mut Buffers,
    limits: Limits,
    metadata_provider: &mut impl MetadataStorage,
    control: impl FnMut(Progress) -> Control,
) -> Result<(TreePlan, Vec<Put>), Error> {
    prepare_tree_observed(
        repo,
        source,
        Encoding {
            buffers,
            limits,
            metadata: metadata_provider,
            observer: None,
        },
        None,
        control,
    )
}

/// Shared encoding context for one descriptor traversal.
pub(in crate::publication) struct Encoding<'run, 'observer, M> {
    pub(in crate::publication) buffers: &'run mut Buffers,
    pub(in crate::publication) limits: Limits,
    pub(in crate::publication) metadata: &'run mut M,
    pub(in crate::publication) observer: Observer<'observer>,
}

pub(in crate::publication) fn prepare_tree_observed(
    repo: &mut Repository,
    source: Source<'_>,
    encoding: Encoding<'_, '_, impl MetadataStorage>,
    locations: Option<&mut Locations<'_>>,
    control: impl FnMut(Progress) -> Control,
) -> Result<(TreePlan, Vec<Put>), Error> {
    let mut retained = Retained {
        repo,
        locations,
        objects: Vec::new(),
        puts: Vec::new(),
        sources: Vec::new(),
    };
    let (input, named_root) = source.parts();
    let root = walk_tree(
        Destination::Retained(&mut retained),
        input,
        named_root,
        encoding,
        control,
    )?;
    Ok((
        TreePlan {
            root,
            objects: retained.objects,
            sources: retained.sources,
        },
        retained.puts,
    ))
}

/// Compute the same postorder content CHKs as full or indexed preparation.
/// Reads and checks the original sources without writing an object store or journal.
/// Indexed sources still require the original directory and its bound path.
/// Measurement does not reserve PUTs or charge stored payload bytes.
pub fn measure_tree(
    source: Source<'_>,
    buffers: &mut Buffers,
    limits: Limits,
    control: impl FnMut(Progress) -> Control,
) -> Result<Vec<MeasuredObject>, Error> {
    measure_tree_observed(
        source,
        Encoding {
            buffers,
            limits,
            metadata: &mut OriginalMetadata,
            observer: None,
        },
        control,
    )
}

pub(in crate::publication) fn measure_tree_observed(
    source: Source<'_>,
    encoding: Encoding<'_, '_, impl MetadataStorage>,
    control: impl FnMut(Progress) -> Control,
) -> Result<Vec<MeasuredObject>, Error> {
    let mut measured = Vec::new();
    let (input, named_root) = source.parts();
    walk_tree(
        Destination::Measured(&mut measured),
        input,
        named_root,
        encoding,
        control,
    )?;
    Ok(measured)
}

fn walk_tree(
    mut destination: Destination<'_, '_, '_>,
    input: &InputDir,
    named_root: Option<&Path>,
    encoding: Encoding<'_, '_, impl MetadataStorage>,
    control: impl FnMut(Progress) -> Control,
) -> Result<Content, Error> {
    let Encoding {
        buffers,
        limits,
        metadata: metadata_provider,
        observer,
    } = encoding;
    let root_stamp = source::stamp(input.descriptor()).map_err(source_error)?;
    let root_path = named_root
        .map(|path| {
            fs::canonicalize(path)
                .map_err(SourceError::from)
                .map_err(source_error)
        })
        .transpose()?;
    if let Some(path) = &root_path {
        let named = InputDir::open(path).map_err(source_error)?;
        if source::stamp(named.descriptor()).map_err(source_error)? != root_stamp {
            return Err(source_error(SourceError::Changed));
        }
    }
    let root_metadata = metadata(&[dir::MIME_ITEM], limits.tree.max_metadata_bytes)?;
    if root_metadata.as_ref().len() > limits.tree.max_retained_metadata_bytes {
        return Err(TreeError::Limit(TreeBudget::Metadata).into());
    }
    let mut prepared = Prepare {
        limits: &limits,
        ledger: Ledger::new(&limits.tree),
        progress: Progress::default(),
        control,
        root_path,
        root_stamp,
        plan_bytes: size_of::<Plan>() + size_of::<TreePlan>(),
        observer,
        inline: inline::Scratch::default(),
    };
    prepared.check()?;
    let (source_hash, mut sizes) = if prepared.observer.is_some() {
        let (hash, sizes) = match metadata_provider.source_scan(limits)? {
            Some(scan) => (scan.hash, scan.sizes),
            None => prepared.scan_source(input, true)?,
        };
        emit(&mut prepared.observer, Event::ScanComplete)?;
        (Some(hash), sizes.into_iter())
    } else {
        (None, Vec::new().into_iter())
    };
    let mut root = prepared.frame(
        metadata_provider,
        root_metadata.wire(),
        input
            .descriptor()
            .try_clone()
            .map_err(SourceError::from)
            .map_err(source_error)?,
        PathBuf::new(),
        None,
    )?;
    if source_hash.is_some() {
        begin_directory(&mut root, &mut sizes, 0)?;
    }
    let mut hash = TreeFingerprint::new();
    hash.record(&root.path, root.source.stamp);
    let mut frames = Vec::new();
    frames
        .try_reserve(limits.tree.max_depth.saturating_add(1))
        .map_err(|_| Error::Limit)?;
    frames.push(root);
    let mut directory = DirectoryWorkspace::default();
    while !frames.is_empty() {
        prepared.check()?;
        let last = frames.len() - 1;
        if frames[last].next < frames[last].source.names.len() {
            let index = frames[last].next;
            let name = &frames[last].source.names[index];
            let path = frames[last].path.join(&name.native);
            if path.as_os_str().as_encoded_bytes().len() > limits.tree.max_path_bytes {
                return Err(TreeError::Limit(TreeBudget::Path).into());
            }
            if frames.len() > limits.tree.max_depth {
                return Err(TreeError::Limit(TreeBudget::Depth).into());
            }
            let kind = name.kind;
            let expected = name.stamp;
            let mut file = frames[last].source.open(index).map_err(source_error)?;
            frames[last].next += 1;
            prepared.entry_metadata(
                metadata_provider,
                &mut frames[last].frame,
                index,
                &file,
                &path,
                kind == Kind::Directory,
            )?;
            if kind == Kind::Directory {
                let parent = ParentEntry {
                    index,
                    stamp: expected,
                };
                let mut frame = prepared.frame(
                    metadata_provider,
                    root_metadata.wire(),
                    file,
                    path,
                    Some(parent),
                )?;
                if source_hash.is_some() {
                    begin_directory(&mut frame, &mut sizes, prepared.ledger.file_bytes)?;
                }
                hash.record(&frame.path, frame.source.stamp);
                frames.push(frame);
                continue;
            }
            emit(&mut prepared.observer, Event::Extracted(&path))?;
            hash.record(&path, expected);
            prepared.admit(expected.bytes, false, &destination)?;
            prepared.named_root_stable(input)?;
            let content = prepared.file(
                &mut destination,
                &mut file,
                &path,
                expected.bytes,
                buffers,
                &frames,
            )?;
            if source::stamp(&file).map_err(source_error)? != expected {
                return Err(source_error(SourceError::Changed));
            }
            frames[last].source.open(index).map_err(source_error)?;
            #[cfg(feature = "extraction")]
            metadata_provider.archive(&mut frames[last].entries[index].metadata)?;
            prepared.bind_child(
                &mut frames[last].frame,
                index,
                content,
                inline::Source::File(&mut file),
                &mut destination,
                buffers,
            )?;
            continue;
        }
        let mut frame = frames.pop().ok_or(Error::Binding)?;
        frame.source.verify().map_err(source_error)?;
        prepared.ledger.release_names(&mut frame);
        let mut records = directory.prepare(
            &frame.frame.entries,
            frame.root_metadata.wire(root_metadata.wire()),
            limits.tree,
            destination.locations(),
        )?;
        let plan = records.plan()?;
        prepared.admit(plan.report().wire_bytes, true, &destination)?;
        let content = prepared.directory(&mut destination, &plan, &frame.path, buffers)?;
        frame.frame.source.verify().map_err(source_error)?;
        let parent_slot = frame.frame.parent_slot;
        // Only a small directory eligible for inline data needs its layout
        // after encoding; release the frame before the final source rescan.
        if let Some(index) = parent_slot {
            let parent = frames.last_mut().ok_or(Error::Binding)?;
            parent.source.open(index).map_err(source_error)?;
            prepared.bind_child(
                &mut parent.frame,
                index,
                content,
                inline::Source::Directory(&plan),
                &mut destination,
                buffers,
            )?;
        }
        drop(records);
        #[cfg(feature = "extraction")]
        if let MetadataUpdate::Replace(body) = &mut frame.root_metadata {
            metadata_provider.archive(body)?;
        }
        prepared.ledger.release(frame.frame);
        drop(frame.root_metadata);
        if parent_slot.is_none() {
            let expected = hash.finish();
            if source_hash.is_some_and(|source| source != expected)
                || sizes.next().is_some()
                || prepared.scan_source(input, false)?.0 != expected
            {
                return Err(source_error(SourceError::Changed));
            }
            prepared.named_root_stable(input)?;
            let _root = destination.sign_latest(content)?;
            emit(&mut prepared.observer, Event::MetadataComplete)?;
            return Ok(content);
        }
    }
    Err(Error::Binding)
}
