//! One explicit bounded file/preparation worker. It never owns a network source.
use super::{
    Error, Limits, Stop,
    catalog::{MetadataRef, TaskRef, VersionDirectory, metadata_relative},
    require_naming_barrier,
    scan::{self, Entry, Snapshot, Watch},
};
use crate::input_tree::{FrameSource, Kind};
use crate::{
    Buffers,
    network::BlockOptions,
    publication::{
        self,
        auto_prepare::{self, Annotations, ArchiveFormat, Destination, Placement, Policy},
    },
};
use gnunet_native::filesystem::Directory;
use std::{
    num::NonZeroU64,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, SyncSender},
    },
    thread::{self, JoinHandle},
};
use tokio::sync::oneshot;
pub(super) struct NamedTask {
    pub binding: TaskRef,
    pub task: publication::ParkedTask,
    pub phase: publication::Phase,
    pub uncertain: bool,
}
impl NamedTask {
    pub fn park(binding: TaskRef, task: publication::Task) -> Result<Self, Error> {
        let status = task.status();
        let task = task.park();
        require_naming_barrier(task.directory_sync(), "publication task")?;
        Ok(Self {
            binding,
            task,
            phase: status.phase,
            uncertain: super::runner::uncertain(status),
        })
    }
    fn prepared(name: Vec<u8>, task: publication::ParkedTask) -> Result<Self, Error> {
        require_naming_barrier(task.directory_sync(), "publication task")?;
        let manifest = task
            .manifest_binding()
            .ok_or(Error::Binding("prepared task has no original manifest"))?;
        let wal_capacity = NonZeroU64::new(task.wal_capacity())
            .ok_or(Error::Binding("prepared task has no WAL capacity"))?;
        Ok(Self {
            binding: TaskRef {
                name,
                manifest,
                wal_capacity,
            },
            task,
            phase: publication::Phase::Ready,
            uncertain: false,
        })
    }
}
pub(super) struct Group {
    pub directory: VersionDirectory,
    pub tasks: Vec<NamedTask>,
    pub uri: Vec<u8>,
    pub bytes: u64,
    pub metadata: Vec<MetadataRef>,
}
pub(super) struct Prepare {
    pub watch: Watch,
    pub entry: Entry,
    pub group_path: PathBuf,
    pub group: VersionDirectory,
    pub blocks: BlockOptions,
    pub policy: Policy,
    pub metadata: crate::extraction::MetadataSettings,
    pub limits: Limits,
}
pub(super) struct Load {
    pub directory: VersionDirectory,
    pub tasks: Vec<TaskRef>,
    pub metadata: Vec<MetadataRef>,
    pub uri: Vec<u8>,
    pub bytes: u64,
    pub limits: Limits,
}
enum Job {
    Load(Box<Load>),
    Activate(Box<publication::ParkedTask>),
    Scan {
        watch: Watch,
        limits: scan::ScanLimits,
    },
    Prepare(Box<Prepare>),
    Size {
        directory: VersionDirectory,
        limits: scan::ScanLimits,
    },
}
enum Value {
    Scan(Snapshot),
    Group(Group),
    Task(Box<publication::Task>),
    Size(u64),
}
struct Request {
    job: Job,
    reply: oneshot::Sender<Result<Value, Error>>,
}
pub(super) struct Worker {
    sender: Option<SyncSender<Request>>,
    finished: Option<oneshot::Receiver<()>>,
    thread: Option<JoinHandle<()>>,
    busy: Arc<AtomicBool>,
    stop: Stop,
}
fn internal_limits(limits: Limits) -> Result<scan::ScanLimits, Error> {
    let mut scan = limits.scan;
    scan.objects = 1_000_000;
    scan.children = 65536;
    scan.depth = 16;
    scan.names_bytes = 64 * 1024 * 1024;
    scan.file_bytes = limits.version_reservation;
    Ok(scan)
}
fn prepare(request: Prepare, buffers: &mut Buffers, stop: &Stop) -> Result<Group, Error> {
    let preparation = auto_prepare::Request::new(
        request.blocks,
        request.limits.publication,
        request.policy,
        Annotations::metadata_only(request.metadata),
        Placement::Content,
    )
    .map_err(Error::Preparation)?;
    let before = scan::single(
        &request.watch,
        &request.entry.name,
        request.limits.scan,
        stop,
    )?;
    if before.entry != request.entry {
        return Err(super::ScanError::Changed.into());
    }
    let prepared = auto_prepare::prepare_owned(
        Destination::new(&request.group_path, request.group.directory()),
        before.source,
        buffers,
        preparation,
        |_| {
            if stop.requested() {
                crate::Control::Cancel
            } else {
                crate::Control::Continue
            }
        },
    )
    .map_err(Error::Preparation)?;
    let after = scan::single(
        &request.watch,
        &request.entry.name,
        request.limits.scan,
        stop,
    )?;
    if after.entry != request.entry {
        return Err(super::ScanError::Changed.into());
    }
    let auto_prepare::Prepared {
        content,
        keywords,
        content_uri,
        metadata,
        directory_sync,
        ..
    } = prepared;
    require_naming_barrier(Some(directory_sync), "prepared version")?;
    let mut tasks = Vec::new();
    tasks
        .try_reserve_exact(
            keywords
                .len()
                .checked_add(1)
                .ok_or(Error::Binding("prepared task count overflow"))?,
        )
        .map_err(|_| Error::Binding("prepared task table allocation"))?;
    tasks.push(NamedTask::prepared(b"content".to_vec(), content.park())?);
    for keyword in keywords {
        let name = keyword.name.into_os_string().into_encoded_bytes();
        super::component(&name)?;
        tasks.push(NamedTask::prepared(name, keyword.task)?);
    }
    let mut retained = Vec::new();
    retained
        .try_reserve_exact(metadata.len())
        .map_err(|_| Error::Binding("metadata binding allocation"))?;
    for artifact in metadata {
        super::component(artifact.name.as_os_str().as_encoded_bytes())?;
        if artifact.relative.is_absolute()
            || artifact
                .relative
                .components()
                .any(|p| !matches!(p, std::path::Component::Normal(_)))
        {
            return Err(Error::Binding("prepared metadata relative path"));
        }
        if !matches!(
            gnunet_fs::Uri::parse(&artifact.target, request.limits.publication.plan.ublock.uri)?,
            gnunet_fs::Uri::Content(_)
        ) {
            return Err(Error::Binding("prepared metadata target mismatch"));
        }
        let hash = artifact.digest();
        let bytes = artifact.wire_bytes();
        retained.push(MetadataRef {
            name: artifact.name.into_os_string().into_encoded_bytes(),
            relative: crate::input_tree::protocol_path(&artifact.relative)
                .map_err(super::ScanError::from)?,
            target: artifact.target,
            hash,
            bytes,
        });
    }
    if !matches!(
        gnunet_fs::Uri::parse(&content_uri, request.limits.publication.plan.ublock.uri)?,
        gnunet_fs::Uri::Content(_)
    ) {
        return Err(Error::Binding("prepared root is not CHK"));
    }
    let actual = scan::owned_bytes(
        request.group.directory(),
        internal_limits(request.limits)?,
        stop,
    )?;
    let future_wal = tasks.iter().try_fold(0u64, |bytes, task| {
        bytes
            .checked_add(task.binding.wal_capacity.get())
            .ok_or(Error::Binding("future WAL quota overflow"))
    })?;
    let bytes = actual
        .checked_add(future_wal)
        .filter(|n| *n <= request.limits.version_reservation)
        .ok_or(Error::Binding(
            "prepared group exceeds original byte reservation",
        ))?;
    Ok(Group {
        directory: request.group,
        tasks,
        uri: content_uri,
        bytes,
        metadata: retained,
    })
}
impl Worker {
    pub fn new(stop: Stop) -> Result<Self, Error> {
        let (sender, receiver) = mpsc::sync_channel::<Request>(1);
        let (done, finished) = oneshot::channel();
        let busy = Arc::new(AtomicBool::new(false));
        let active = Arc::clone(&busy);
        let cancellation = stop.clone();
        let thread = thread::Builder::new()
            .name("gnunet-auto-share-files".to_owned())
            .spawn(move || {
                let mut buffers = Buffers::new();
                while let Ok(request) = receiver.recv() {
                    let result = if cancellation.requested() {
                        Err(super::ScanError::Stopped.into())
                    } else {
                        match request.job {
                            Job::Load(job) => load(*job, &cancellation).map(Value::Group),
                            Job::Activate(task) => task
                                .activate()
                                .map(|task| Value::Task(Box::new(task)))
                                .map_err(Error::Task),
                            Job::Scan { watch, limits } => {
                                scan::observe(&watch, limits, &cancellation)
                                    .map(Value::Scan)
                                    .map_err(Error::Scan)
                            }
                            Job::Prepare(job) => {
                                prepare(*job, &mut buffers, &cancellation).map(Value::Group)
                            }
                            Job::Size { directory, limits } => {
                                scan::owned_bytes(directory.directory(), limits, &cancellation)
                                    .map(Value::Size)
                                    .map_err(Error::Scan)
                            }
                        }
                    };
                    // A canceled observation cannot make a pending job reusable: only the actual
                    // worker completion clears busy. Dropped prepared tasks admit no native IO.
                    active.store(false, Ordering::Release);
                    let _unobserved = request.reply.send(result);
                }
                drop(buffers);
                let _closed = done.send(());
            })?;
        Ok(Self {
            sender: Some(sender),
            finished: Some(finished),
            thread: Some(thread),
            busy,
            stop,
        })
    }
    async fn call(&mut self, job: Job) -> Result<Value, Error> {
        if self.stop.requested() {
            return Err(super::ScanError::Stopped.into());
        }
        if self
            .busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(Error::Binding("original file worker remains busy"));
        }
        let (reply, receive) = oneshot::channel();
        let Some(sender) = &self.sender else {
            self.busy.store(false, Ordering::Release);
            return Err(Error::Binding("file worker already retired"));
        };
        if let Err(error) = sender.try_send(Request { job, reply }) {
            self.busy.store(false, Ordering::Release);
            return Err(Error::Io(std::io::Error::other(error.to_string())));
        }
        receive
            .await
            .map_err(|_| Error::Binding("original file worker ended without its result"))?
    }
    pub async fn scan(
        &mut self,
        watch: Watch,
        limits: scan::ScanLimits,
    ) -> Result<Snapshot, Error> {
        match self.call(Job::Scan { watch, limits }).await? {
            Value::Scan(v) => Ok(v),
            _ => Err(Error::Binding("wrong original worker result")),
        }
    }
    pub async fn prepare(&mut self, request: Prepare) -> Result<Group, Error> {
        match self.call(Job::Prepare(Box::new(request))).await? {
            Value::Group(value) => Ok(value),
            _ => Err(Error::Binding("wrong original worker result")),
        }
    }
    pub async fn load(&mut self, request: Load) -> Result<Group, Error> {
        match self.call(Job::Load(Box::new(request))).await? {
            Value::Group(group) => Ok(group),
            _ => Err(Error::Binding("wrong restore worker result")),
        }
    }
    pub async fn activate(
        &mut self,
        task: publication::ParkedTask,
    ) -> Result<publication::Task, Error> {
        match self.call(Job::Activate(Box::new(task))).await? {
            Value::Task(task) => Ok(*task),
            _ => Err(Error::Binding("wrong original task activation result")),
        }
    }
    pub async fn size(
        &mut self,
        directory: VersionDirectory,
        limits: Limits,
    ) -> Result<u64, Error> {
        match self
            .call(Job::Size {
                directory,
                limits: internal_limits(limits)?,
            })
            .await?
        {
            Value::Size(v) => Ok(v),
            _ => Err(Error::Binding("wrong original size result")),
        }
    }
    /// No fresh clock or force-cancel fiction. The original bounded job observes
    /// stop between filesystem/encoding operations; a synchronous OS call may block.
    /// After the worker's final resource-drop signal, join retains actual outcome.
    pub async fn shutdown(&mut self) -> Result<(), Error> {
        self.stop.request();
        self.sender = None;
        let lost = if let Some(done) = self.finished.take() {
            done.await.is_err()
        } else {
            false
        };
        let panicked = self.thread.take().is_some_and(|t| t.join().is_err());
        if panicked {
            return Err(Error::Binding("auto-share file worker panicked"));
        }
        if lost {
            return Err(Error::Binding(
                "file worker closed without final resource report",
            ));
        }
        Ok(())
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.stop.request();
        self.sender = None;
    }
}

/// Compare the whole immediate group namespace before allocating/opening any
/// restored Task plan. Listing metadata is descriptor-anchored, sorted, bounded
/// and contains no file payload reads. Task-owned markers/WAL/block files remain
/// inside the exact Task directories and are checked by the existing Task loader.
/// Ordinary group metadata files are explicit File members, never extra Tasks.
fn restore_members(request: &Load, root: &Directory, stop: &Stop) -> Result<FrameSource, Error> {
    if request.tasks.is_empty()
        || request.tasks.len() > 4097
        || u64::try_from(request.metadata.len())
            .map_err(|_| Error::Binding("restore metadata count"))?
            > request.limits.scan.objects
    {
        return Err(Error::Binding("restored group member bounds"));
    }
    let count = request
        .tasks
        .len()
        .checked_add(request.metadata.len())
        .ok_or(Error::Binding("restore member count overflow"))?;
    // Borrow only names already retained by this original catalog version.
    // This small bounded index precedes the much larger Task/WAL recovery set.
    let mut wanted = Vec::new();
    wanted
        .try_reserve_exact(count)
        .map_err(|_| Error::Binding("restore member index allocation"))?;
    let mut names_bytes = 0usize;
    for (name, kind) in request
        .tasks
        .iter()
        .map(|t| (t.name.as_slice(), Kind::Directory))
        .chain(
            request
                .metadata
                .iter()
                .map(|m| (m.name.as_slice(), Kind::File)),
        )
    {
        if stop.requested() {
            return Err(super::ScanError::Stopped.into());
        }
        super::component(name)?;
        if name.len() > 255 {
            return Err(Error::Binding("restore member name bound"));
        }
        names_bytes = names_bytes
            .checked_add(name.len())
            .ok_or(Error::Binding("restore member name budget overflow"))?;
        wanted.push((name, kind));
    }
    wanted.sort_unstable_by(|a, b| a.0.cmp(b.0));
    if wanted.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(Error::Binding("duplicate restored Task/metadata member"));
    }
    if stop.requested() {
        return Err(super::ScanError::Stopped.into());
    }
    let members = FrameSource::scan(root.as_file().try_clone()?, count, 255, names_bytes)
        .map_err(super::ScanError::from)?;
    if members.names.len() != wanted.len()
        || members
            .names
            .iter()
            .zip(&wanted)
            .any(|(actual, (name, kind))| {
                gnunet_native::os_bytes::encode(&actual.native).as_ref() != *name
                    || actual.stamp.kind != *kind
            })
    {
        return Err(Error::Binding(
            "restored group Task/metadata collection mismatch",
        ));
    }
    members.verify().map_err(super::ScanError::from)?;
    Ok(members)
}

fn load(request: Load, stop: &Stop) -> Result<Group, Error> {
    use std::io::Read;
    let directory = request.directory.directory();
    require_naming_barrier(Some(directory.sync()?), "recovered version")?;
    let members = restore_members(&request, directory, stop)?;
    // Charge each original locked WAL before reading its records or repairing it.
    let mut recovery_bytes = request.limits.preparation.max_group_plan_bytes as u64;
    let mut tasks = Vec::new();
    tasks
        .try_reserve_exact(request.tasks.len())
        .map_err(|_| Error::Binding("restore task allocation"))?;
    let mut bindings = request.tasks.into_iter();
    let root_ref = bindings
        .next()
        .ok_or(Error::Binding("restored group has no content"))?;
    let content_task = open_task(
        directory,
        &root_ref,
        request.limits,
        &mut recovery_bytes,
        stop,
    )?;
    let manifest = content_task.manifest();
    let uri_limits = manifest.limits.ublock.uri;
    let archive_format = ArchiveFormat::new(manifest.limits, request.limits.preparation.metadata);
    let artifact = &manifest.plan.artifact;
    let (content, objects) = match artifact {
        publication::plan::Artifact::File(c)
        | publication::plan::Artifact::IndexedFile { content: c, .. } => (*c, 1),
        publication::plan::Artifact::Tree(tree) => (tree.root, tree.objects.len()),
        _ => return Err(Error::Binding("missing restored content")),
    };
    if root_ref.name != b"content"
        || !matches!(gnunet_fs::Uri::parse(&request.uri, uri_limits)?, gnunet_fs::Uri::Content(c) if c == content)
    {
        return Err(Error::Binding("restored content CHK mismatch"));
    }
    if request.metadata.len() != objects {
        return Err(Error::Binding("incomplete original metadata collection"));
    }
    let mut bytes = Vec::new();
    for (ordinal, m) in request.metadata.iter().enumerate() {
        if stop.requested() {
            return Err(super::ScanError::Stopped.into());
        }
        metadata_relative(&m.relative)?;
        let file = directory.open_file(super::component(&m.name)?.as_ref())?;
        let stat = file.metadata()?;
        if !stat.is_file() || stat.len() != m.bytes as u64 || m.bytes > archive_format.max_bytes() {
            return Err(Error::Binding("restored metadata length/type"));
        }
        let read_limit = m
            .bytes
            .checked_add(1)
            .ok_or(Error::Binding("restored metadata length overflow"))?;
        bytes.clear();
        bytes
            .try_reserve_exact(read_limit)
            .map_err(|_| Error::Binding("metadata restore allocation"))?;
        file.take(read_limit as u64).read_to_end(&mut bytes)?;
        if bytes.len() != m.bytes || gnunet_crypto::hash512(&bytes) != m.hash {
            return Err(Error::Binding("restored metadata bytes not original"));
        }
        archive_format
            .wire(&bytes)
            .map_err(|_| Error::Binding("restored metadata v2"))?;
        let gnunet_fs::Uri::Content(content) = gnunet_fs::Uri::parse(&m.target, uri_limits)? else {
            return Err(Error::Binding("restored metadata target CHK"));
        };
        // Prepared artifact descriptors and the original manifest share postorder.
        let matches = match artifact {
            publication::plan::Artifact::File(c)
            | publication::plan::Artifact::IndexedFile { content: c, .. } => {
                m.relative.is_empty() && *c == content
            }
            publication::plan::Artifact::Tree(tree) => tree
                .objects
                .get(ordinal)
                .is_some_and(|o| o.path == m.relative && o.content == content),
            _ => false,
        };
        if !matches {
            return Err(Error::Binding("restored metadata object binding"));
        }
    }
    drop(bytes);
    tasks.push(NamedTask::park(root_ref, content_task)?);
    for reference in bindings {
        let task = open_task(
            directory,
            &reference,
            request.limits,
            &mut recovery_bytes,
            stop,
        )?;
        if !matches!(
            task.manifest().plan.artifact,
            publication::plan::Artifact::Keywords { .. }
        ) {
            return Err(Error::Binding("restored task artifact mismatch"));
        }
        tasks.push(NamedTask::park(reference, task)?);
    }
    // No member may have appeared/disappeared while the original recovery set
    // was opened; child WAL recovery does not change the immediate group names.
    members.verify().map_err(super::ScanError::from)?;
    Ok(Group {
        directory: request.directory,
        tasks,
        uri: request.uri,
        bytes: request.bytes,
        metadata: request.metadata,
    })
}

fn open_task(
    parent: &Directory,
    reference: &TaskRef,
    limits: Limits,
    recovery_bytes: &mut u64,
    stop: &Stop,
) -> Result<publication::Task, Error> {
    if stop.requested() {
        return Err(super::ScanError::Stopped.into());
    }
    let name = super::component(&reference.name)?;
    let mut storage = limits.publication.storage;
    storage.max_file_bytes = storage.max_file_bytes.min(reference.wal_capacity.get());
    publication::Task::open_bound_at(
        parent.as_file(),
        &name,
        storage,
        reference.manifest,
        recovery_bytes,
    )
    .map_err(Error::Task)
}
