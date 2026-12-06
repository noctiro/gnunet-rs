//! Bounded atomic private catalog under the existing anchored FS owned-store lock.
//! Publication task WALs retain authority for individual original mutations.
use super::{
    Error, ExternalState, Limits, Location, component,
    location::{Access, Placement},
    relative, require_naming_barrier,
    scan::{Entry, EntryKind, Watch},
};
use crate::durable::store::{ManifestBinding, Store};
use gnunet_native::{DirectorySync, filesystem::Directory};
use std::{
    ffi::OsStr,
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::Arc,
};
mod codec;
mod image;
use image::Image;
const MARK: u16 = 0x4153;
const MAGIC: &[u8; 8] = b"FSASHR06";
const IMAGE: &str = "catalog.image";
const NEXT: &str = "catalog.next";
pub(super) const MAX_IMAGE: usize = 8 * 1024 * 1024;
const MANIFEST_HEADER: usize = 48;
const MAX_MANIFEST_PATH: usize = 4096;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Phase {
    Preparing,
    Ready,
    Blocked,
    Complete,
    Superseded,
}
#[derive(Clone, Debug)]
pub(super) struct TaskRef {
    pub name: Vec<u8>,
    pub manifest: ManifestBinding,
    /// WAL bytes charged to this task when the group was prepared.
    pub wal_capacity: NonZeroU64,
}
#[derive(Clone, Debug)]
pub(super) struct MetadataRef {
    pub name: Vec<u8>,
    pub relative: Vec<u8>,
    pub target: Vec<u8>,
    pub hash: [u8; 64],
    pub bytes: usize,
}
/// A retained actual original reply is diagnostic evidence only. No decoder can
/// use this raw projection to mint a publication::NativeResult or accepted ACK.
#[derive(Clone, Debug)]
pub(super) struct Reply {
    pub task: usize,
    pub index: bool,
    pub attempt: usize,
    pub request: [u8; 64],
    pub bytes: Vec<u8>,
}
#[derive(Clone, Debug)]
pub(super) struct Version {
    pub id: u64,
    pub name: Vec<u8>,
    pub fingerprint: [u8; 64],
    pub kind: EntryKind,
    pub phase: Phase,
    pub tasks: Vec<TaskRef>,
    pub metadata: Vec<MetadataRef>,
    pub uri: Vec<u8>,
    pub charged: u64,
    pub replies: Vec<Reply>,
}

/// The exact group selected by the held catalog directory.
#[derive(Clone)]
pub(super) struct VersionDirectory {
    id: u64,
    directory: Arc<Directory>,
}
impl VersionDirectory {
    fn new(id: u64, directory: Directory) -> Self {
        Self {
            id,
            directory: Arc::new(directory),
        }
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn directory(&self) -> &Directory {
        &self.directory
    }
}
pub(super) struct Catalog {
    store: Store,
    image: Image,
    placement: Placement,
    state_id: crate::FileIdentity,
    pub versions: Vec<Version>,
    limits: Limits,
    generation: u64,
    next: u64,
    fenced: bool,
}

fn copy(b: &[u8]) -> Result<Vec<u8>, Error> {
    let mut v = Vec::new();
    v.try_reserve_exact(b.len())
        .map_err(|_| Error::Binding("catalog allocation bound"))?;
    v.extend_from_slice(b);
    Ok(v)
}

fn check_wal_reservation(tasks: &[TaskRef], mut charged: u64) -> Result<(), Error> {
    for task in tasks {
        charged = charged
            .checked_sub(task.wal_capacity.get())
            .ok_or(Error::Binding("task WAL capacity exceeds version charge"))?;
    }
    Ok(())
}

fn io(
    stage: &'static str,
    visible: bool,
    error: std::io::Error,
    cleanup: Option<std::io::Error>,
) -> Error {
    Error::Catalog {
        stage,
        visible,
        original: std::sync::Arc::new(error),
        cleanup: cleanup.map(std::sync::Arc::new),
    }
}
impl Catalog {
    pub fn open(location: Location<'_>, limits: Limits) -> Result<Self, Error> {
        Self::open_selected(Placement::open(location, limits)?, limits)
    }

    pub fn initialize(source: &Path, state: &ExternalState, limits: Limits) -> Result<(), Error> {
        Self::open_selected(Placement::initialize(source, state, limits)?, limits).map(drop)
    }

    fn open_selected(placement: Placement, limits: Limits) -> Result<Self, Error> {
        let root_bytes = gnunet_native::os_bytes::encode(placement.source.as_os_str());
        if root_bytes.len() > MAX_MANIFEST_PATH {
            return Err(Error::Binding("auto-share root path bound"));
        }
        let mut prefix = [0; MANIFEST_HEADER];
        prefix[..8].copy_from_slice(MAGIC);
        prefix[8..40].copy_from_slice(placement.source_id.as_bytes());
        prefix[40..].copy_from_slice(&(root_bytes.len() as u64).to_be_bytes());
        let mut marker = Vec::new();
        marker
            .try_reserve_exact(prefix.len() + root_bytes.len())
            .map_err(|_| Error::Binding("catalog manifest allocation"))?;
        marker.extend_from_slice(&prefix);
        marker.extend_from_slice(&root_bytes);
        placement.verify_parent()?;
        let parent = placement.parent();
        let name = placement.name();
        let (store, created) = match placement.access()? {
            Access::Create => {
                require_naming_barrier(Some(parent.sync()?), "state parent")?;
                let mut store = Store::create_at(parent.as_file(), name, limits.catalog)?;
                require_naming_barrier(store.directory_sync(), "catalog")?;
                store.append(MARK, &marker)?;
                (store, true)
            }
            Access::Reopen(expected) => (
                Store::open_marked_at(
                    parent.as_file(),
                    name,
                    limits.catalog,
                    expected,
                    MARK,
                    &marker,
                )?,
                false,
            ),
        };
        require_naming_barrier(store.directory_sync(), "catalog")?;
        let state_id = crate::FileIdentity::of(store.directory())?;
        let mut image = Image::new(store.directory())?;
        let recovered =
            image.read(|reader, bytes| codec::decode(reader, bytes, store.task_id(), limits))?;
        let mut this = Self {
            store,
            image,
            placement,
            state_id,
            versions: Vec::new(),
            limits,
            generation: 0,
            next: 1,
            fenced: false,
        };
        match recovered {
            Some(recovered) => {
                this.generation = recovered.generation;
                this.next = recovered.next;
                this.versions = recovered.versions;
            }
            None => {
                if !created {
                    return Err(Error::Binding(
                        "marked auto-share root lost canonical image",
                    ));
                }
                // Only the truly fresh owned-store header (generation0, no group directory)
                // may initialize. Existing incomplete/foreign namespace is not empty success.
                let directory = crate::input_tree::FrameSource::scan(
                    this.store.directory().try_clone()?,
                    16,
                    255,
                    4096,
                )
                .map_err(super::ScanError::from)?;
                if directory.names.iter().any(|n| {
                    n.native != OsStr::new(".lock") && n.native != OsStr::new("records.wal")
                }) {
                    return Err(Error::Binding(
                        "existing auto-share catalog lost canonical image",
                    ));
                }
                this.commit()?;
            }
        }
        this.image
            .verify_version_names(this.limits.versions, |id| {
                this.versions.binary_search_by_key(&id, |v| v.id).is_ok()
            })?;
        this.check_live()?;
        this.image.recover_temp()?;
        this.require_durable_names()?;
        Ok(this)
    }
    fn check_ownership(&self) -> Result<(), Error> {
        if self.fenced {
            return Err(Error::Binding("auto-share catalog is fenced"));
        }
        self.placement.verify_parent()?;
        self.store.verify()?;
        Ok(())
    }
    pub(super) fn check_live(&mut self) -> Result<(), Error> {
        self.check_ownership()
            .and_then(|()| self.image.selected())
            .inspect_err(|_| self.fenced = true)
    }
    pub fn directory_sync(&self) -> Option<gnunet_native::DirectorySync> {
        if self.fenced {
            return None;
        }
        Some(
            match (self.store.directory_sync()?, self.image.directory_sync()?) {
                (DirectorySync::Synchronized, DirectorySync::Synchronized) => {
                    DirectorySync::Synchronized
                }
                _ => DirectorySync::Unavailable,
            },
        )
    }
    pub fn require_durable_names(&self) -> Result<(), Error> {
        // Opening the locked Store synchronizes its directory and parent before
        // reading the recovered image. Any subsequent replacement has its own
        // naming receipt and cannot rely on the opening barrier.
        require_naming_barrier(
            self.image.directory_sync().or(self.store.directory_sync()),
            "catalog",
        )
    }
    pub fn watch(&self) -> Watch {
        Watch {
            root: self.placement.source.clone(),
            root_id: self.placement.source_id,
            state_id: self.state_id,
        }
    }
    pub fn last(&self, name: &[u8]) -> Option<&Version> {
        self.versions.iter().rev().find(|v| v.name == name)
    }
    pub fn version(&self, id: u64) -> Result<&Version, Error> {
        self.versions
            .iter()
            .find(|v| v.id == id)
            .ok_or(Error::Binding("unknown original version"))
    }
    pub fn path(&self, id: u64) -> PathBuf {
        self.placement.state_path.join(relative(id))
    }
    pub fn open_version(&self, id: u64) -> Result<Option<VersionDirectory>, Error> {
        self.version(id)?;
        match self.image.open_version(relative(id).as_os_str()) {
            Ok(directory) => Ok(Some(VersionDirectory::new(id, directory))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub fn check_version(&mut self, version: &VersionDirectory) -> Result<(), Error> {
        self.check_live()?;
        if !self
            .image
            .selects_version(relative(version.id).as_os_str(), version.directory())?
        {
            return Err(Error::Binding("original version directory changed"));
        }
        Ok(())
    }

    pub fn reserve(&mut self, entry: &Entry) -> Result<VersionDirectory, Error> {
        self.check_live()?;
        self.require_durable_names()?;
        if self.versions.len() == self.limits.versions {
            return Err(Error::Binding("auto-share version bound exhausted"));
        }
        if self
            .last(&entry.name)
            .is_some_and(|v| v.phase == Phase::Blocked)
        {
            return Err(Error::Binding("original unknown version blocks this path"));
        }
        if !self.versions.iter().any(|v| v.name == entry.name) {
            let mut names = std::collections::HashSet::new();
            names
                .try_reserve(self.limits.entries)
                .map_err(|_| Error::Binding("catalog name allocation"))?;
            for v in &self.versions {
                names.insert(v.name.as_slice());
            }
            if names.len() >= self.limits.entries {
                return Err(Error::Binding("auto-share entry bound exhausted"));
            }
        }
        let used = self.versions.iter().try_fold(0u64, |n, v| {
            n.checked_add(v.charged)
                .ok_or(Error::Binding("catalog quota overflow"))
        })?;
        if used
            .checked_add(self.limits.version_reservation)
            .is_none_or(|n| n > self.limits.retained_bytes)
        {
            return Err(Error::Binding("auto-share retained file quota exhausted"));
        }
        let id = self.next;
        self.next = id
            .checked_add(1)
            .ok_or(Error::Binding("version identifier exhausted"))?;
        self.versions
            .try_reserve(1)
            .map_err(|_| Error::Binding("catalog version allocation"))?;
        self.versions.push(Version {
            id,
            name: copy(&entry.name)?,
            fingerprint: entry.fingerprint,
            kind: entry.kind,
            phase: Phase::Preparing,
            tasks: Vec::new(),
            metadata: Vec::new(),
            uri: Vec::new(),
            charged: self.limits.version_reservation,
            replies: Vec::new(),
        });
        self.commit()?;
        // Actual original intent is durable before this fresh path is made. A crash
        // here burns the id; this path is never renamed/reused for another version.
        self.require_durable_names()?;
        let directory = self.image.create_version(relative(id).as_os_str())?;
        self.require_durable_names()?;
        Ok(VersionDirectory::new(id, directory))
    }
    pub fn prepared(
        &mut self,
        version: &VersionDirectory,
        tasks: Vec<TaskRef>,
        metadata: Vec<MetadataRef>,
        uri: Vec<u8>,
        bytes: u64,
    ) -> Result<(), Error> {
        self.check_version(version)?;
        let v = self
            .versions
            .iter_mut()
            .find(|v| v.id == version.id)
            .ok_or(Error::Binding("prepared unknown version"))?;
        if v.phase != Phase::Preparing || tasks.is_empty() || bytes > v.charged {
            return Err(Error::Binding("prepared version/budget mismatch"));
        }
        check_wal_reservation(&tasks, bytes)?;
        for t in &tasks {
            component(&t.name)?;
        }
        v.tasks = tasks;
        v.metadata = metadata;
        v.uri = uri;
        v.charged = bytes;
        v.phase = Phase::Ready;
        self.commit()?;
        self.require_durable_names()
    }
    pub fn phase(&mut self, id: u64, phase: Phase, replies: Vec<Reply>) -> Result<(), Error> {
        let v = self
            .versions
            .iter_mut()
            .find(|v| v.id == id)
            .ok_or(Error::Binding("unknown original version transition"))?;
        if v.phase == Phase::Blocked && phase != Phase::Blocked {
            return Err(Error::Binding("cannot revive fenced original version"));
        }
        if phase == Phase::Complete && v.phase != Phase::Ready {
            return Err(Error::Binding("unprepared version cannot complete"));
        }
        v.phase = phase;
        if !replies.is_empty() {
            v.replies = replies
        }
        self.commit()
    }
    pub fn account(&mut self, id: u64, bytes: u64) -> Result<(), Error> {
        let v = self
            .versions
            .iter_mut()
            .find(|v| v.id == id)
            .ok_or(Error::Binding("unknown retained version"))?;
        if bytes > v.charged {
            return Err(Error::Binding("owned group grew beyond reserved bytes"));
        }
        v.charged = bytes;
        self.commit()
    }

    pub fn account_directory(
        &mut self,
        version: &VersionDirectory,
        bytes: u64,
    ) -> Result<(), Error> {
        self.check_version(version)?;
        self.account(version.id, bytes)
    }
    fn commit(&mut self) -> Result<(), Error> {
        self.check_ownership().inspect_err(|_| self.fenced = true)?;
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(Error::Binding("catalog generation exhausted"))?;
        let encoded = codec::Snapshot {
            task_id: self.store.task_id(),
            generation,
            next: self.next,
            versions: &self.versions,
        }
        .prepare()?;
        if let Err(error) = self.image.write(encoded.len(), |out| encoded.write(out)) {
            self.fenced = true;
            return Err(error);
        }
        self.require_durable_names()
            .inspect_err(|_| self.fenced = true)?;
        self.generation = generation;
        Ok(())
    }
}

/// Empty denotes the selected top-level object; every other component is literal.
pub(super) fn metadata_relative(bytes: &[u8]) -> Result<(), Error> {
    if bytes.contains(&0)
        || !bytes.is_empty()
            && bytes
                .split(|b| *b == b'/')
                .any(|p| p.is_empty() || matches!(p, b"." | b".."))
    {
        return Err(Error::Binding("invalid metadata coordinate"));
    }
    let native = crate::output::from_protocol_name(bytes)
        .map_err(|_| Error::Binding("metadata coordinate encoding"))?;
    if Path::new(native)
        .components()
        .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return Err(Error::Binding("metadata relative coordinate"));
    }
    Ok(())
}
