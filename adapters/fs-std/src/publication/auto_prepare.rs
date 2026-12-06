//! Publication-specific task/KSK preparation over the shared extraction core.
mod metadata;
mod request;
mod selection;
mod simulation;
pub(crate) use metadata::ArchiveFormat;
pub use metadata::{MetadataArtifact, RootMetadata};
pub use request::{Annotations, Placement, Policy, Request, RootKeywords};
pub use simulation::simulate;

use super::plan::tree::{Event, MetadataSite, MetadataStorage, emit, root_file_progress};
use super::{Limits, ParkedTask, Task, plan, store::Store};
use crate::{
    Buffers, Control, Progress,
    extraction::{self, Budget, Context, zeros},
    input_tree::{InputDir, Kind, Selected, SourceError, stamp},
    network::BlockOptions,
};
use gnunet_fs::{Content, Keywords, Location, Uri, metadata as md};
use gnunet_native::filesystem::Directory;
use metadata::MetadataStore;
use std::{
    cell::{Cell, RefCell},
    ffi::OsStr,
    fmt, fs,
    path::{Path, PathBuf},
};
fn extraction_limits(limits: plan::Limits) -> extraction::Limits {
    let tree = limits.tree;
    extraction::Limits {
        tree: crate::input_tree::Limits {
            max_depth: tree.max_depth,
            max_entries: tree.max_entries,
            max_children: tree.max_children,
            max_name_bytes: tree.max_name_bytes,
            max_path_bytes: tree.max_path_bytes,
            max_retained_name_bytes: tree.max_retained_name_bytes,
        },
        max_file_bytes: limits.file.max_file_bytes,
        max_source_bytes: tree.max_file_bytes,
        max_metadata_bytes: tree.max_metadata_bytes,
        max_retained_metadata_bytes: tree.max_retained_metadata_bytes,
        max_total_metadata_bytes: tree.max_total_metadata_bytes,
        metadata: limits.ublock.metadata,
        max_keyword_bytes: limits.ublock.max_label_bytes,
    }
}
impl<C: FnMut(Progress) -> Control> Context<C> {
    fn admit_task(&self, manifest: &super::Manifest, body_bytes: usize) -> Result<(), plan::Error> {
        self.check()?;
        // Actual plan length and actual existing-codec WAL body, including row/
        // framing slack. The independently bounded single-plan workspace is
        // temporary; this charge precedes its first durable manifest append.
        let bytes = manifest
            .plan
            .retained_bytes()?
            .checked_add(body_bytes)
            .and_then(|n| n.checked_add(128))
            .and_then(|n| n.checked_mul(2))
            .and_then(|n| n.checked_add(std::mem::size_of::<Task>()))
            .ok_or(plan::Error::Limit)?;
        self.budget
            .borrow_mut()
            .add(bytes)
            .map_err(plan::Error::from)
    }
}
/// Original refusal; a failed preparation may leave owned immutable task files
/// but never starts a remote mutation. The group owner decides its cleanup.
#[derive(Debug)]
pub enum Failure {
    /// Invalid or excessive explicit resource/date policy.
    Policy,
    /// Original native I/O failure, with the actual errno intact.
    Io(std::io::Error),
    /// Original artifact/source/budget/cancellation refusal.
    Plan(plan::Error),
    /// Original durable Task preparation failure.
    Publication(Box<super::Failure>),
}
impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy => f.write_str("invalid auto-share preparation policy"),
            Self::Io(e) => e.fmt(f),
            Self::Plan(e) => e.fmt(f),
            Self::Publication(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Policy => None,
            Self::Io(e) => Some(e),
            Self::Plan(e) => Some(e),
            Self::Publication(e) => Some(e.as_ref()),
        }
    }
}
impl From<std::io::Error> for Failure {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<plan::Error> for Failure {
    fn from(e: plan::Error) -> Self {
        Self::Plan(e)
    }
}
impl From<gnunet_types::Error> for Failure {
    fn from(e: gnunet_types::Error) -> Self {
        Self::Plan(e.into())
    }
}

impl From<extraction::Error> for plan::Error {
    fn from(error: extraction::Error) -> Self {
        fn clean_stop(error: &extraction::Error) -> bool {
            match error {
                extraction::Error::Cancelled => true,
                extraction::Error::Extractor(failure)
                    if failure.cleanup.is_none() && failure.restore.is_none() =>
                {
                    matches!(&failure.cause, gnunet_extractor_host::Cause::Caller(original) if clean_stop(original))
                }
                _ => false,
            }
        }
        if clean_stop(&error) {
            Self::MetadataCancelled(Box::new(error))
        } else {
            Self::MetadataSource(Box::new(error))
        }
    }
}

impl From<extraction::Error> for Failure {
    fn from(error: extraction::Error) -> Self {
        Self::Plan(error.into())
    }
}

impl From<SourceError> for Failure {
    fn from(error: SourceError) -> Self {
        Self::from(extraction::Error::from(error))
    }
}
/// Actual prepared KSK task. Its whole ordered PUT plan must settle independently.
pub struct KeywordTask {
    /// Original locked journal. Load its plan when this keyword task runs.
    pub task: ParkedTask,
    /// Literal group-relative directory, always keyword-N.
    pub name: PathBuf,
}
/// Complete local preparation only; original network results remain required.
pub struct Prepared {
    /// Actual content Task, always at content.
    pub content: Task,
    /// Per-object KSK tasks for selected automatic and explicit labels.
    pub keywords: Vec<KeywordTask>,
    /// Canonical selected content root CHK or signed LOC URI.
    pub content_uri: Vec<u8>,
    /// Synchronized metadata artifacts in content postorder.
    pub metadata: Vec<MetadataArtifact>,
    /// Exact root artifact bytes when requested through [`RootMetadata::RetainWire`].
    pub root_metadata: Option<Vec<u8>>,
    /// Actual group-directory naming barrier after metadata file synchronization.
    pub directory_sync: gnunet_native::DirectorySync,
}
impl Prepared {
    /// Stable group-relative content task directory.
    #[must_use]
    pub fn content_name(&self) -> &Path {
        Path::new("content")
    }
}

fn canonical_uri(value: Uri<'_>, limits: Limits) -> Result<Vec<u8>, Failure> {
    let n = value.encoded_len()?;
    if n > limits.plan.ublock.uri.max_input_bytes {
        return Err(Failure::Policy);
    }
    let mut out = zeros(n)?;
    value.encode(&mut out)?;
    Ok(out)
}
struct KeywordInput<'a> {
    group: &'a Directory,
    name: PathBuf,
    target: Uri<'a>,
    metadata: md::Wire<'a>,
    keywords: Keywords<'a>,
    blocks: BlockOptions,
    limits: Limits,
}
fn keyword_task<C: FnMut(Progress) -> Control>(
    input: KeywordInput<'_>,
    context: &Context<C>,
) -> Result<KeywordTask, Failure> {
    context.check()?;
    let KeywordInput {
        group,
        name,
        target,
        metadata,
        keywords,
        blocks,
        limits,
    } = input;
    if keywords.len() > limits.plan.ublock.uri.max_keywords || keywords.len() > limits.plan.max_puts
    {
        return Err(Failure::Policy);
    }
    let persisted = Task::persist(
        || Store::create_at(group.as_file(), name.as_os_str(), limits.storage),
        blocks,
        limits.plan,
        None,
        |repo| {
            plan::prepare_keywords(
                repo,
                keywords,
                target,
                Some(md::Encoding::Wire(metadata)),
                limits.plan,
            )
        },
        |manifest, bytes| {
            context.admit_task(manifest, bytes)?;
            context
                .budget
                .borrow_mut()
                .add(name.as_os_str().as_encoded_bytes().len())
                .map_err(plan::Error::from)
        },
    )
    .map_err(Failure::Publication)?;
    Ok(KeywordTask {
        task: persisted.park(),
        name,
    })
}
fn artifact_content(task: &Task) -> Result<Content, Failure> {
    match &task.manifest().plan.artifact {
        plan::Artifact::File(c) | plan::Artifact::IndexedFile { content: c, .. } => Ok(*c),
        plan::Artifact::Tree(tree) => Ok(tree.root),
        _ => Err(Failure::Plan(plan::Error::Binding)),
    }
}
/// The name is checked against the original directory; all writes use its handle.
pub(crate) struct Destination<'a> {
    path: &'a Path,
    directory: &'a Directory,
}

impl<'a> Destination<'a> {
    pub(crate) const fn new(path: &'a Path, directory: &'a Directory) -> Self {
        Self { path, directory }
    }

    fn verify_source(&self, source: &Selected) -> Result<(), Failure> {
        source.verify()?;
        let original = source.stamp();
        if original.kind == Kind::Directory {
            let input = fs::canonicalize(source.path())?;
            let named = InputDir::open(&input)?;
            if stamp(named.descriptor())? != original {
                return Err(SourceError::Changed.into());
            }
            let destination = fs::canonicalize(self.path)?;
            if crate::FileIdentity::of(Directory::open(&destination)?.as_file())?
                != crate::FileIdentity::of(self.directory.as_file())?
                || destination.starts_with(input)
            {
                return Err(Failure::Policy);
            }
        }
        Ok(())
    }
}

/// Prepare an immutable group under an exclusively owned, empty directory.
/// The caller drives cancellation and owns cleanup of any partial local work.
/// This function does not publish files or advertise keywords to a service.
pub fn prepare(
    group_root: &Path,
    input: &Path,
    buffers: &mut Buffers,
    request: Request<'_>,
    control: impl FnMut(Progress) -> Control,
) -> Result<Prepared, Failure> {
    let group = Directory::open(group_root)?;
    let group_id = crate::FileIdentity::of(group.as_file())?;
    let prepared = prepare_owned(
        Destination::new(group_root, &group),
        Selected::open(input)?,
        buffers,
        request,
        control,
    )?;
    if crate::FileIdentity::of(Directory::open(group_root)?.as_file())? != group_id {
        return Err(Failure::Policy);
    }
    Ok(prepared)
}

/// Prepare through the catalog's existing directory and source owners.
pub(crate) fn prepare_owned(
    destination: Destination<'_>,
    mut source: Selected,
    buffers: &mut Buffers,
    request: Request<'_>,
    control: impl FnMut(Progress) -> Control,
) -> Result<Prepared, Failure> {
    let Request {
        blocks,
        limits,
        policy,
        annotations,
        placement,
        settings_bytes,
    } = request;
    let Annotations {
        metadata,
        root_keywords,
        mut observer,
        root_metadata: root_selection,
    } = annotations;
    let context = Context {
        control: RefCell::new(control),
        progress: Cell::new(Progress::default()),
        budget: RefCell::new(Budget {
            used: settings_bytes,
            limit: policy.max_group_plan_bytes,
        }),
    };
    let context_ref = &context;
    let mut sign = match placement {
        Placement::Content => None,
        Placement::Signed(signer) => {
            Some(move |content| -> Result<Option<Location>, plan::Error> {
                context_ref.check()?;
                let location = signer(content)?;
                context_ref.check()?;
                if location.is_some() {
                    context_ref
                        .budget
                        .borrow_mut()
                        .add(2 * std::mem::size_of::<(usize, Location)>())?;
                }
                Ok(location)
            })
        }
    };
    let mut locations = sign
        .as_mut()
        .map(|signer| plan::tree::Locations::new(signer));
    context.check()?;
    destination.verify_source(&source)?;
    let original = source.stamp();
    let group = destination.directory;
    let selected =
        selection::Selection::scan(&source, limits, policy, metadata, &context, &mut observer)?;
    let mut extractor = MetadataStore::new(selected, policy, limits, &context, group);
    let (input, file) = source.encoding_input();
    let content = if original.kind == Kind::Directory {
        let directory = InputDir::from_descriptor(file)?;
        let source = if policy.indexed {
            plan::tree::Source::Indexed {
                input: &directory,
                named_root: input,
            }
        } else {
            plan::tree::Source::Full(&directory)
        };
        Task::prepare_admitted(
            group.as_file(),
            OsStr::new("content"),
            blocks,
            limits,
            |repo| {
                let (tree, puts) = plan::tree::prepare_tree_observed(
                    repo,
                    source,
                    plan::tree::Encoding {
                        buffers,
                        limits: limits.plan,
                        metadata: &mut extractor,
                        observer: observer.take(),
                    },
                    locations.as_mut(),
                    |p| context.report(p),
                )?;
                Ok(plan::Plan {
                    artifact: plan::Artifact::Tree(tree),
                    puts,
                })
            },
            |manifest, bytes| context.admit_task(manifest, bytes),
        )
        .map_err(Failure::Publication)?
    } else {
        emit(&mut observer, Event::ScanComplete)?;
        let mut body = extractor.prepare_body(
            file,
            Path::new(""),
            MetadataSite::File,
            policy.metadata.max_metadata_bytes,
        )?;
        emit(&mut observer, Event::Extracted(Path::new("")))?;
        emit(&mut observer, Event::MetadataComplete)?;
        let report = root_file_progress(&mut observer, original.bytes, |p| context.report(p));
        let task = Task::prepare_admitted(
            group.as_file(),
            OsStr::new("content"),
            blocks,
            limits,
            |repo| {
                if policy.indexed {
                    let prepared =
                        plan::indexed::prepare(repo, file, input, buffers, limits.plan, report)?;
                    Ok(plan::Plan {
                        artifact: plan::Artifact::IndexedFile {
                            content: prepared.content,
                            source: prepared.source,
                        },
                        puts: prepared.puts,
                    })
                } else {
                    plan::prepare_file(repo, file, buffers, limits.plan, report)
                }
            },
            |manifest, bytes| context.admit_task(manifest, bytes),
        )
        .map_err(Failure::Publication)?;
        if stamp(file)? != original {
            return Err(SourceError::Changed.into());
        }
        if let Some(locations) = &mut locations {
            let _root = locations.sign(0, artifact_content(&task)?)?;
        }
        extractor.archive(&mut body)?;
        task
    };
    context.check()?;
    let root = artifact_content(&content)?;
    let count = match &content.manifest().plan.artifact {
        plan::Artifact::Tree(t) => t.objects.len(),
        _ => 1,
    };
    let archived = extractor.completed(count)?;
    let root_uri = locations
        .as_ref()
        .and_then(|owner| owner.values.last())
        .filter(|(index, _)| *index + 1 == count)
        .map_or(root.uri(), |(_, location)| Uri::Location(*location));
    let content_uri = canonical_uri(root_uri, limits)?;
    let mut locations = locations
        .into_iter()
        .flat_map(|owner| owner.values)
        .peekable();
    let keyword_capacity = if policy.metadata.extract {
        count.min(policy.max_keyword_tasks)
    } else {
        usize::from(!root_keywords.is_empty())
    };
    let collection = count
        .checked_mul(std::mem::size_of::<MetadataArtifact>())
        .and_then(|n| {
            n.checked_add(keyword_capacity.checked_mul(std::mem::size_of::<KeywordTask>())?)
        })
        .ok_or(Failure::Policy)?;
    context.budget.borrow_mut().add(
        collection
            .checked_add(content_uri.capacity())
            .ok_or(Failure::Policy)?,
    )?;
    let mut metadata = Vec::new();
    metadata
        .try_reserve_exact(count)
        .map_err(|_| Failure::Policy)?;
    let mut keywords = Vec::new();
    keywords
        .try_reserve_exact(keyword_capacity)
        .map_err(|_| Failure::Policy)?;
    let no_explicit = RootKeywords::default();
    let mut root_metadata = None;
    let mut scratch = Vec::new();
    let archive_format = ArchiveFormat::new(limits.plan, policy.metadata);
    for (i, mut archive) in archived.into_iter().enumerate() {
        context.check()?;
        let (relative, target) = match &content.manifest().plan.artifact {
            plan::Artifact::Tree(t) => {
                let object = &t.objects[i];
                (
                    Path::new(
                        crate::output::from_protocol_name(&object.path)
                            .map_err(plan::Error::from)?,
                    ),
                    object.content,
                )
            }
            _ => (Path::new(""), root),
        };
        let root = relative.as_os_str().is_empty();
        let retain_root = root && matches!(root_selection, RootMetadata::RetainWire);
        let buffer = if retain_root {
            root_metadata.insert(Vec::new())
        } else {
            &mut scratch
        };
        archive.read(group, buffer)?;
        let selected_terms = std::mem::take(&mut archive.query_terms);
        let target = if locations.peek().is_some_and(|(index, _)| *index == i) {
            Uri::Location(locations.next().ok_or(Failure::Policy)?.1)
        } else {
            target.uri()
        };
        let target_uri = canonical_uri(target, limits)?;
        // The extraction store charged the archived body separately.
        let descriptor = relative
            .as_os_str()
            .as_encoded_bytes()
            .len()
            .checked_add(target_uri.capacity())
            .and_then(|n| n.checked_add(archive.name.as_os_str().as_encoded_bytes().len()))
            .ok_or(Failure::Policy)?;
        context.budget.borrow_mut().add(descriptor)?;
        context.check()?;
        let explicit = if root { root_keywords } else { &no_explicit };
        let terms = explicit.with_automatic(&selected_terms)?;
        if !terms.is_empty() {
            if keywords.len() >= policy.max_keyword_tasks {
                return Err(Failure::Policy);
            }
            let wire = archive_format.wire(buffer)?;
            let input = KeywordInput {
                group,
                name: PathBuf::from(format!("keyword-{}", keywords.len())),
                target,
                metadata: wire,
                keywords: Keywords::new(&terms)?,
                blocks,
                limits,
            };
            keywords.push(keyword_task(input, &context)?);
        }
        drop(terms);
        drop(selected_terms);
        let group_charge = archive.group_charge;
        let kept_charge = if retain_root { buffer.capacity() } else { 0 };
        context
            .budget
            .borrow_mut()
            .replace(group_charge, kept_charge)?;
        metadata.push(archive.bind(relative, target_uri)?);
    }
    context.check()?;
    source.verify()?;
    let directory_sync = group.sync()?;
    context.check()?;
    Ok(Prepared {
        content,
        keywords,
        content_uri,
        metadata,
        root_metadata,
        directory_sync,
    })
}
