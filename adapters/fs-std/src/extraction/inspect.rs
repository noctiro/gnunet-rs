//! Metadata-only descriptor walk. No repository, payload encoder or task exists.
use super::*;
use crate::input_tree::{self as source, FrameSource, Kind};
use std::fmt;

/// One actual extraction result. Ownership crosses the caller's bounded sink;
/// no CHK, publication task or service acknowledgement is represented here.
pub struct ExtractedObject {
    /// Exact source-root-relative path; empty identifies the selected input.
    pub relative: PathBuf,
    /// Actual descriptor kind, not a filename-based guess.
    pub directory: bool,
    /// Observed regular-file size; directories use zero. This is not bytes read.
    pub source_bytes: u64,
    /// Complete standard uncompressed v2 metadata from the selected extractor.
    pub metadata: Vec<u8>,
    /// Exact automatic query terms before manual top-level annotations.
    pub keywords: Vec<Vec<u8>>,
    /// Actual optional native provider observations for this descriptor.
    pub provider: Option<gnunet_extractor_host::Observation>,
}

/// Synchronous metadata inspection phases over the descriptor walk.
pub enum InspectionEvent<'a> {
    /// The current descriptor was accepted for metadata inspection.
    Scanning {
        /// Path relative to the originally selected source.
        relative: &'a Path,
        /// The actual descriptor is a directory.
        directory: bool,
    },
    /// The regular file's metadata and keywords were selected.
    Extracted(&'a Path),
    /// The descriptor walk and metadata provider have finished cleanly.
    Complete,
}
impl ExtractedObject {
    /// Actual retained Rust storage for this result, excluding allocator/RSS
    /// overhead and the independent provider workspace.
    pub fn retained_bytes(&self) -> Result<usize, Error> {
        std::mem::size_of::<Self>()
            .checked_add(self.heap_bytes()?)
            .ok_or(Error::Limit)
    }
    pub(crate) fn heap_bytes(&self) -> Result<usize, Error> {
        self.keyword_bytes()?
            .checked_add(self.relative.capacity())
            .and_then(|n| n.checked_add(self.metadata.capacity()))
            .ok_or(Error::Limit)
    }
    pub(crate) fn keyword_bytes(&self) -> Result<usize, Error> {
        self.keywords.iter().try_fold(
            self.keywords
                .capacity()
                .checked_mul(std::mem::size_of::<Vec<u8>>())
                .ok_or(Error::Limit)?,
            |n, term| n.checked_add(term.capacity()).ok_or(Error::Limit),
        )
    }
}
/// Actual completed extraction work, including a prefix on failure. Delivering
/// an object to a sink does not prove stdout flush or any publication.
#[derive(Clone, Copy, Debug, Default)]
pub struct InspectionReport {
    /// Actual extracted file/directory objects, including the selected root.
    pub objects: u64,
    /// Actual regular-file objects inspected.
    pub files: u64,
    /// Actual directory objects inspected.
    pub directories: u64,
    /// Sum of observed regular-file sizes, without claiming payload reads.
    pub source_bytes: u64,
    /// Actual standard metadata bytes generated.
    pub metadata_bytes: u64,
    /// Actual automatic terms generated, including each object's own terms.
    pub keywords: u64,
}
impl InspectionReport {
    pub(super) fn record(&mut self, object: &ExtractedObject, limits: Limits) -> Result<(), Error> {
        *self = Self {
            objects: self.objects.checked_add(1).ok_or(Error::Policy)?,
            files: self
                .files
                .checked_add(u64::from(!object.directory))
                .ok_or(Error::Policy)?,
            directories: self
                .directories
                .checked_add(u64::from(object.directory))
                .ok_or(Error::Policy)?,
            source_bytes: self
                .source_bytes
                .checked_add(object.source_bytes)
                .filter(|n| *n <= limits.max_source_bytes)
                .ok_or(Error::Policy)?,
            metadata_bytes: self
                .metadata_bytes
                .checked_add(object.metadata.len() as u64)
                .filter(|n| *n <= limits.max_total_metadata_bytes)
                .ok_or(Error::Policy)?,
            keywords: self
                .keywords
                .checked_add(object.keywords.len() as u64)
                .ok_or(Error::Policy)?,
        };
        Ok(())
    }
}
/// Original extraction/sink/provider-close cause with the actual completed prefix.
#[derive(Debug)]
pub struct InspectionFailure {
    /// Actual work before refusal/cancellation, not a complete tree assertion.
    pub report: InspectionReport,
    /// Original typed cause, including independent provider cleanup when present.
    pub cause: Error,
}
impl fmt::Display for InspectionFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.cause.fmt(f)
    }
}
impl std::error::Error for InspectionFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}
fn source_error(error: source::SourceError) -> Error {
    Error::Source(error)
}
struct Frame {
    source: FrameSource,
    path: PathBuf,
    next: usize,
}
impl Frame {
    fn retained_bytes(&self) -> Result<usize, Error> {
        self.source.names.iter().try_fold(
            self.source
                .names
                .capacity()
                .checked_mul(std::mem::size_of::<source::Name>())
                .and_then(|n| n.checked_add(self.path.capacity()))
                .ok_or(Error::Policy)?,
            |n, name| n.checked_add(name.native.capacity()).ok_or(Error::Policy),
        )
    }
}
struct Sink<V, E> {
    visit: V,
    observe: E,
}

fn emit<C: FnMut(Progress) -> Control>(
    extractor: &mut Extractor<'_, C>,
    file: &File,
    relative: &Path,
    directory: bool,
    limits: Limits,
    report: &mut InspectionReport,
    sink: &mut Sink<
        impl FnMut(ExtractedObject, source::Stamp) -> Result<(), Error>,
        impl FnMut(InspectionEvent<'_>) -> Result<(), Error>,
    >,
) -> Result<(), Error> {
    extractor.context.check()?;
    let original = source::stamp(file).map_err(source_error)?;
    (sink.observe)(InspectionEvent::Scanning {
        relative,
        directory,
    })?;
    let maximum = limits.object_metadata_bytes(extractor.policy);
    let base = if directory {
        let item = gnunet_fs::directory::MIME_ITEM;
        encode_values(
            &[Value::copy(item)?],
            Policy {
                max_metadata_bytes: maximum,
                ..extractor.policy
            },
        )?
    } else {
        Vec::new()
    };
    let mut object = extractor.extract_one(file, relative, directory, &base, maximum)?;
    let keywords = object.take_keywords(extractor.policy)?;
    if source::stamp(file).map_err(source_error)? != original {
        return Err(Error::SourceChanged);
    }
    let object = ExtractedObject {
        relative: PathBuf::from(gnunet_native::os_bytes::decode_owned(copy(
            &gnunet_native::os_bytes::encode(relative.as_os_str()),
        )?)?),
        directory,
        source_bytes: if directory { 0 } else { original.bytes },
        metadata: object.wire,
        keywords,
        provider: object.provider,
    };
    if !directory {
        (sink.observe)(InspectionEvent::Extracted(relative))?;
    }
    let owned = object.retained_bytes()?;
    {
        let mut budget = extractor.context.budget.borrow_mut();
        budget.add(owned)?;
        budget.replace(owned, 0)?;
    }
    report.record(&object, limits)?;
    (sink.visit)(object, original)?;
    extractor.context.check()?;
    if source::stamp(file).map_err(source_error)? != original {
        return Err(Error::SourceChanged);
    }
    Ok(())
}

/// Inspect selected metadata and automatic terms without preparing publication
/// payloads. Restored PDF bindings verify the original document digest when used.
/// The caller supplies one synchronous
/// worker and a bounded streaming sink; this function creates no thread, socket
/// or artifact. Existing descriptor-root scanning refuses links/special files.
/// Native plugin and filesystem calls cannot be forcibly preempted; control is
/// checked before/after each original operation and sink delivery. Each object
/// is checked while its descriptor is held; streaming is not an atomic snapshot
/// of a mutable tree. The sink must release results or impose its own bound.
pub fn inspect_with_metadata(
    input: &Path,
    limits: Limits,
    policy: Policy,
    metadata: MetadataSettings,
    control: impl FnMut(Progress) -> Control,
    visit: impl FnMut(ExtractedObject) -> Result<(), Error>,
) -> Result<InspectionReport, Box<InspectionFailure>> {
    inspect_observed(input, limits, policy, metadata, control, visit, |_| Ok(()))
}

/// Inspect through the same bounded worker and additionally observe actual
/// discovery, extraction and completion phases in descriptor-walk order.
pub fn inspect_observed(
    input: &Path,
    limits: Limits,
    policy: Policy,
    metadata: MetadataSettings,
    control: impl FnMut(Progress) -> Control,
    mut visit: impl FnMut(ExtractedObject) -> Result<(), Error>,
    observe: impl FnMut(InspectionEvent<'_>) -> Result<(), Error>,
) -> Result<InspectionReport, Box<InspectionFailure>> {
    inspect_bound(
        InspectionInput::Named(input),
        limits,
        policy,
        metadata,
        control,
        |object, _| visit(object),
        observe,
    )
}

pub(crate) enum InspectionInput<'a> {
    Named(&'a Path),
    #[cfg(feature = "network")]
    Selected(&'a source::Selected),
}

pub(super) fn inspect_bound(
    input: InspectionInput<'_>,
    limits: Limits,
    mut policy: Policy,
    metadata: MetadataSettings,
    control: impl FnMut(Progress) -> Control,
    visit: impl FnMut(ExtractedObject, source::Stamp) -> Result<(), Error>,
    observe: impl FnMut(InspectionEvent<'_>) -> Result<(), Error>,
) -> Result<InspectionReport, Box<InspectionFailure>> {
    let mut sink = Sink { visit, observe };
    let mut report = InspectionReport::default();
    let outcome = (|| -> Result<(), Error> {
        policy.extract &= metadata.automatic_keywords_enabled();
        policy.validate(limits)?;
        let settings_bytes = metadata.retained_bytes()?;
        if settings_bytes > policy.max_retained_bytes {
            return Err(Error::Policy);
        }
        let context = Context {
            control: RefCell::new(control),
            progress: Cell::new(Progress::default()),
            budget: RefCell::new(Budget {
                used: settings_bytes,
                limit: policy.max_retained_bytes,
            }),
        };
        context.check()?;
        let named;
        let selected = match input {
            InspectionInput::Named(path) => {
                named = source::Selected::open(path)?;
                &named
            }
            #[cfg(feature = "network")]
            InspectionInput::Selected(selected) => selected,
        };
        selected.verify()?;
        let mut extractor = Extractor::new(selected.path(), policy, limits, &context, &metadata)?;
        extractor.manual = metadata.manual();
        extractor.provider = metadata.open(&context, policy, limits.max_file_bytes)?;
        let result = (|| -> Result<(), Error> {
            selected.verify()?;
            if selected.stamp().kind == Kind::File {
                return emit(
                    &mut extractor,
                    selected.descriptor(),
                    Path::new(""),
                    false,
                    limits,
                    &mut report,
                    &mut sink,
                );
            }
            let cap = limits.tree;
            let directory = InputDir::from_descriptor(selected.descriptor())?;
            let original = selected.stamp();
            let frames = cap.max_depth.checked_add(1).ok_or(Error::Policy)?;
            let fixed = frames
                .checked_mul(std::mem::size_of::<Frame>())
                .ok_or(Error::Policy)?;
            if fixed
                .checked_add(settings_bytes)
                .is_none_or(|n| n > policy.max_retained_bytes)
            {
                return Err(Error::Policy);
            }
            let mut stack = Vec::new();
            stack.try_reserve_exact(frames).map_err(|_| Error::Policy)?;
            let first = FrameSource::scan(
                directory.descriptor().try_clone()?,
                cap.max_children,
                cap.max_name_bytes,
                cap.max_retained_name_bytes,
            )
            .map_err(source_error)?;
            if first.stamp != original {
                return Err(source_error(source::SourceError::Changed));
            }
            stack.push(Frame {
                source: first,
                path: PathBuf::new(),
                next: 0,
            });
            let mut entries = stack[0].source.names.len() as u64;
            let mut charged_stack = 0;
            loop {
                context.check()?;
                let retained = stack.iter().try_fold(
                    stack
                        .capacity()
                        .checked_mul(std::mem::size_of::<Frame>())
                        .ok_or(Error::Policy)?,
                    |n, frame| n.checked_add(frame.retained_bytes()?).ok_or(Error::Policy),
                )?;
                let names = stack.iter().try_fold(0usize, |n, frame| {
                    n.checked_add(frame.source.names_bytes).ok_or(Error::Policy)
                })?;
                if entries > cap.max_entries
                    || names > cap.max_retained_name_bytes
                    || retained
                        .checked_add(settings_bytes)
                        .is_none_or(|n| n > policy.max_retained_bytes)
                {
                    return Err(Error::Policy);
                }
                context
                    .budget
                    .borrow_mut()
                    .replace(charged_stack, retained)?;
                charged_stack = retained;
                if report.objects == 0 {
                    emit(
                        &mut extractor,
                        directory.descriptor(),
                        Path::new(""),
                        true,
                        limits,
                        &mut report,
                        &mut sink,
                    )?;
                }
                let depth = stack.len();
                let Some(parent) = stack.last_mut() else {
                    break;
                };
                if parent.next == parent.source.names.len() {
                    parent.source.verify().map_err(source_error)?;
                    stack.pop();
                    continue;
                }
                let index = parent.next;
                parent.next += 1;
                let name = &parent.source.names[index];
                let path_bytes = parent
                    .path
                    .as_os_str()
                    .as_encoded_bytes()
                    .len()
                    .checked_add(name.native.as_encoded_bytes().len())
                    .and_then(|n| n.checked_add(usize::from(!parent.path.as_os_str().is_empty())))
                    .ok_or(Error::Policy)?;
                if path_bytes > cap.max_path_bytes || depth > cap.max_depth {
                    return Err(Error::Policy);
                }
                let mut path = PathBuf::new();
                path.try_reserve_exact(path_bytes)
                    .map_err(|_| Error::Policy)?;
                path.push(&parent.path);
                path.push(&name.native);
                let child = parent.source.open(index).map_err(source_error)?;
                let directory = name.kind == Kind::Directory;
                let original = name.stamp;
                emit(
                    &mut extractor,
                    &child,
                    &path,
                    directory,
                    limits,
                    &mut report,
                    &mut sink,
                )?;
                parent.source.open(index).map_err(source_error)?;
                if directory {
                    let frame = FrameSource::scan(
                        child,
                        cap.max_children,
                        cap.max_name_bytes,
                        cap.max_retained_name_bytes.saturating_sub(names),
                    )
                    .map_err(source_error)?;
                    if frame.stamp != original {
                        return Err(source_error(source::SourceError::Changed));
                    }
                    entries = entries
                        .checked_add(frame.names.len() as u64)
                        .ok_or(Error::Policy)?;
                    stack.push(Frame {
                        source: frame,
                        path,
                        next: 0,
                    });
                }
            }
            Ok(())
        })();
        metadata::finish(
            extractor.provider.take(),
            result.and_then(|()| selected.verify().map_err(source_error)),
        )?;
        (sink.observe)(InspectionEvent::Complete)
    })();
    outcome
        .map(|()| report)
        .map_err(|cause| Box::new(InspectionFailure { report, cause }))
}

#[cfg(test)]
mod tests;
