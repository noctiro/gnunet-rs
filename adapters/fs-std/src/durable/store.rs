//! Bounded durable task records, exclusive physical writer and uncertain append fence.
//! These private Rust bytes are not a GNUnet wire or C-persistence format.
mod format;
#[cfg(test)]
mod tests;
use crate::FileIdentity;
use gnunet_native::{
    DirectorySync,
    filesystem::{Directory, ExclusiveFile, FileReader, private_single_file_identity},
};
use std::{
    error,
    ffi::{OsStr, OsString},
    fmt,
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::Arc,
};
const LOCK: &str = ".lock";
const WAL: &str = "records.wal";
/// Explicit retained-memory and on-disk limits, checked before append I/O.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum number of complete record index entries.
    pub max_records: usize,
    /// Maximum body length of any one record.
    pub max_body_bytes: usize,
    /// Index allocation bytes, including old plus replacement allocation during
    /// growth. This does not account for typed task state held by consumers.
    pub max_index_bytes: usize,
    /// Maximum actual capacity of the sole reusable complete-record buffer.
    /// An uncertain append owns that buffer exclusively until this owner drops.
    pub max_scratch_bytes: usize,
    /// Complete WAL bytes, including header, record headers and checksums.
    pub max_file_bytes: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_records: 65536,
            max_body_bytes: 8 * 1024 * 1024,
            max_index_bytes: 16 * 1024 * 1024,
            max_scratch_bytes: 8 * 1024 * 1024 + format::RECORD_HEADER + format::DIGEST,
            max_file_bytes: 64 * 1024 * 1024,
        }
    }
}
impl Limits {
    fn validate(self) -> Result<(), Error> {
        if self.max_records == 0
            || self.max_body_bytes > u32::MAX as usize
            || self.max_index_bytes < std::mem::size_of::<Record>()
            || self.max_scratch_bytes < format::RECORD_HEADER + format::DIGEST
            || self.max_file_bytes < format::HEADER as u64
        {
            return Err(Error::before("limits", FailureKind::Limit));
        }
        Ok(())
    }
}
/// Certainty of this requested record, not an assertion that no directory exists.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Certainty {
    /// No append bytes were exposed by this operation.
    NotWritten,
    /// Header/record/truncation or a naming barrier may have taken effect.
    Unknown,
}
/// Stable classification; never recover certainty by parsing display strings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FailureKind {
    /// Original native I/O refusal.
    Io,
    /// Explicit caller byte/record bound refused.
    Limit,
    /// Bounded allocation could not be reserved.
    Allocation,
    /// Fixed private framing fields are invalid.
    Malformed,
    /// The stored format version is unsupported.
    Version,
    /// A complete checksum or present checksum prefix is invalid.
    Checksum,
    /// The next record number is not contiguous.
    Sequence,
    /// Another physical writer retains the original lock.
    Locked,
    /// An anchored name, physical file, or expected task binding did not match.
    Authority,
}
/// Original failure shared by the returned error and retained writer fence.
#[derive(Debug)]
pub struct Failure {
    /// Exact native/recovery stage.
    pub stage: &'static str,
    /// Stable classification.
    pub kind: FailureKind,
    /// Original requested-record certainty.
    pub certainty: Certainty,
    /// Original native cause, including errno; absent for structural refusals.
    pub io: Option<Arc<io::Error>>,
}
/// Clone keeps the same original native cause; a later append does not replace it.
#[derive(Clone, Debug)]
pub struct Error(Arc<Failure>);
impl Error {
    fn new(
        stage: &'static str,
        kind: FailureKind,
        certainty: Certainty,
        io: Option<io::Error>,
    ) -> Self {
        Self(Arc::new(Failure {
            stage,
            kind,
            certainty,
            io: io.map(Arc::new),
        }))
    }
    fn before(stage: &'static str, kind: FailureKind) -> Self {
        Self::new(stage, kind, Certainty::NotWritten, None)
    }
    fn native(stage: &'static str, certainty: Certainty, error: impl Into<io::Error>) -> Self {
        Self::new(stage, FailureKind::Io, certainty, Some(error.into()))
    }
    fn with_certainty(&self, certainty: Certainty) -> Self {
        Self(Arc::new(Failure {
            stage: self.0.stage,
            kind: self.0.kind,
            certainty,
            io: self.0.io.clone(),
        }))
    }
    /// Original immutable failure fields.
    #[must_use]
    pub fn failure(&self) -> &Failure {
        &self.0
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "FS task store {}: {:?} ({:?})",
            self.0.stage, self.0.kind, self.0.certainty
        )?;
        if let Some(error) = &self.0.io {
            write!(f, ": {error}")?;
        }
        Ok(())
    }
}
impl error::Error for Error {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        self.0
            .io
            .as_ref()
            .map(|e| e.as_ref() as &(dyn error::Error + 'static))
    }
}
/// One exact complete record. A view does not authenticate its typed task meaning.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordView<'a> {
    /// Strictly contiguous record number starting at one.
    pub sequence: u64,
    /// Caller-owned bounded record type; zero is not specially interpreted.
    pub kind: u16,
    /// Exact body, including arbitrary NUL/non-UTF8 bytes.
    pub bytes: &'a [u8],
}
#[derive(Clone, Copy)]
struct Record {
    sequence: u64,
    kind: u16,
    offset: u64,
    body_len: usize,
    digest: [u8; format::DIGEST],
}
/// The task header and first committed record expected by an association.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ManifestBinding {
    pub(crate) task_id: [u8; 32],
    pub(crate) digest: [u8; format::DIGEST],
}

enum OpenExpectation<'a> {
    Directory(Option<FileIdentity>, Option<Marker<'a>>),
    Manifest {
        physical: Option<FileIdentity>,
        binding: ManifestBinding,
    },
}

impl OpenExpectation<'_> {
    fn physical(&self) -> Option<FileIdentity> {
        match self {
            Self::Directory(physical, _) => *physical,
            Self::Manifest { physical, .. } => *physical,
        }
    }
}

struct Marker<'a> {
    kind: u16,
    body: &'a [u8],
}

enum FirstRecord<'a> {
    Only(Marker<'a>),
    Digest(&'a [u8; format::DIGEST]),
}

impl FirstRecord<'_> {
    fn matches(&self, kind: u16, frame: &[u8], digest: &[u8; format::DIGEST]) -> bool {
        match self {
            Self::Only(marker) => {
                kind == marker.kind
                    && frame[format::RECORD_HEADER..frame.len() - format::DIGEST] == *marker.body
            }
            Self::Digest(expected) => *expected == digest,
        }
    }
}

struct Pending {
    sequence: u64,
    kind: u16,
    frame: Vec<u8>,
}
/// One stable native lock owner owns this anchored WAL until drop. It is never unlinked.
/// Accepted metadata and one reusable frame remain bounded by Limits; historical
/// bodies stay on the WAL. These are store limits, not a task-wide RAM budget.
/// Appends are synchronous
/// barriers: place this owner on a host worker if fsync must not block an executor.
pub struct Store {
    parent: Directory,
    name: OsString,
    root: Directory,
    root_id: FileIdentity,
    lock: ExclusiveFile,
    lock_id: FileIdentity,
    wal: File,
    wal_id: FileIdentity,
    wal_reader: FileReader,
    naming_sync: Option<DirectorySync>,
    task_id: [u8; 32],
    limits: Limits,
    scratch: Vec<u8>,
    rows: Vec<Record>,
    end: u64,
    repaired_tail: u64,
    pending: Option<Pending>,
    failure: Option<Error>,
}
impl Store {
    /// Borrow the original anchored directory for crate-owned child stores.
    /// This is not a new naming or durability receipt.
    pub(crate) fn directory(&self) -> &File {
        self.root.as_file()
    }

    /// Physical identity captured from the original held directory.
    pub(crate) const fn directory_identity(&self) -> FileIdentity {
        self.root_id
    }

    /// Create a NEW task directory below an existing caller-selected parent.
    /// A failed create leaves its original directory/files for inspection.
    pub fn create(path: impl AsRef<Path>, limits: Limits) -> Result<Self, Error> {
        limits.validate()?;
        let (parent, name) = parent(path.as_ref())?;
        Self::create_named(parent, name, limits)
    }
    /// Create one child under the caller's original directory descriptor.
    /// The parent pathname is never resolved again and existing children refuse.
    pub(crate) fn create_at(parent: &File, name: &OsStr, limits: Limits) -> Result<Self, Error> {
        limits.validate()?;
        let (parent, name) = child(parent, name)?;
        Self::create_named(parent, name, limits)
    }
    fn create_named(parent: Directory, name: OsString, limits: Limits) -> Result<Self, Error> {
        let mut id = [0; 32];
        gnunet_native::entropy::fill(&mut id)
            .map_err(|error| Error::native("task-id-entropy", Certainty::NotWritten, error))?;
        let root = parent
            .create_private_directory(&name)
            .map_err(|error| Error::native("create-directory", Certainty::NotWritten, error))?;
        root.validate_private().map_err(|error| {
            Error::new(
                "created-directory-privacy",
                FailureKind::Authority,
                Certainty::NotWritten,
                Some(error),
            )
        })?;
        let lock = lock_file(regular(&root, LOCK, Creation::New)?)?;
        let mut wal = regular(&root, WAL, Creation::New)?;
        wal.write_all(&format::header(&id))
            .map_err(|error| Error::native("create-header-write", Certainty::Unknown, error))?;
        wal.sync_all()
            .map_err(|error| Error::native("create-header-sync", Certainty::Unknown, error))?;
        lock.sync_all()
            .map_err(|error| Error::native("create-lock-sync", Certainty::Unknown, error))?;
        let mut store = Self::assembled(parent, name, root, lock, wal, id, limits)?;
        store.refresh_naming("create-root-sync", "create-parent-sync")?;
        store.verify()?;
        Ok(store)
    }
    /// Reopen under the stable original lock, validate every complete record,
    /// repair only a provably incomplete final frame, and refresh durability.
    pub fn open(path: impl AsRef<Path>, limits: Limits) -> Result<Self, Error> {
        Self::open_inner(path, limits, None)
    }
    /// Open only the registered physical directory. Its actual root descriptor
    /// is checked before any lock/WAL open, recovery write or sync barrier.
    #[cfg(all(feature = "network", any(feature = "extraction", test)))]
    pub(crate) fn open_registered(
        path: impl AsRef<Path>,
        limits: Limits,
        expected: crate::FileIdentity,
    ) -> Result<Self, Error> {
        Self::open_inner(path, limits, Some(expected))
    }
    /// Reopen an association only with its original directory, task ID and
    /// first committed record. All three checks precede tail recovery.
    pub(crate) fn open_exact(
        path: &Path,
        limits: Limits,
        physical: FileIdentity,
        manifest: ManifestBinding,
    ) -> Result<Self, Error> {
        limits.validate()?;
        let (parent, name) = parent(path)?;
        Self::open_named(
            parent,
            name,
            limits,
            OpenExpectation::Manifest {
                physical: Some(physical),
                binding: manifest,
            },
            None,
        )
    }
    fn open_inner(
        path: impl AsRef<Path>,
        limits: Limits,
        expected: Option<FileIdentity>,
    ) -> Result<Self, Error> {
        limits.validate()?;
        let (parent, name) = parent(path.as_ref())?;
        Self::open_named(
            parent,
            name,
            limits,
            OpenExpectation::Directory(expected, None),
            None,
        )
    }
    /// Open a child of the original caller-owned directory, preserving its
    /// physical naming/lock/recovery checks without another parent resolution.
    pub(crate) fn open_at(parent: &File, name: &OsStr, limits: Limits) -> Result<Self, Error> {
        limits.validate()?;
        let (parent, name) = child(parent, name)?;
        Self::open_named(
            parent,
            name,
            limits,
            OpenExpectation::Directory(None, None),
            None,
        )
    }

    /// Open one immutable association record; unrelated or extended WALs are left untouched.
    #[cfg(feature = "auto-share")]
    pub(crate) fn open_marked_at(
        parent: &File,
        name: &OsStr,
        limits: Limits,
        expected: Option<FileIdentity>,
        kind: u16,
        body: &[u8],
    ) -> Result<Self, Error> {
        limits.validate()?;
        let (parent, name) = child(parent, name)?;
        Self::open_named(
            parent,
            name,
            limits,
            OpenExpectation::Directory(expected, Some(Marker { kind, body })),
            None,
        )
    }
    /// Check the child binding and debit its locked physical length before recovery.
    #[cfg(feature = "auto-share")]
    pub(crate) fn open_bound_at(
        parent: &File,
        name: &OsStr,
        limits: Limits,
        expected: ManifestBinding,
        recovery_bytes: &mut u64,
    ) -> Result<Self, Error> {
        limits.validate()?;
        let (parent, name) = child(parent, name)?;
        Self::open_named(
            parent,
            name,
            limits,
            OpenExpectation::Manifest {
                physical: None,
                binding: expected,
            },
            Some(recovery_bytes),
        )
    }
    fn open_named(
        parent: Directory,
        name: OsString,
        limits: Limits,
        expected: OpenExpectation<'_>,
        recovery_bytes: Option<&mut u64>,
    ) -> Result<Self, Error> {
        let root = parent
            .open_directory(&name)
            .map_err(|error| Error::native("open-directory", Certainty::NotWritten, error))?;
        root.validate_private().map_err(|error| {
            Error::new(
                "directory-privacy",
                FailureKind::Authority,
                Certainty::NotWritten,
                Some(error),
            )
        })?;
        if let Some(expected) = expected.physical() {
            let actual = FileIdentity::of(root.as_file()).map_err(|error| {
                Error::native("registered-directory-stat", Certainty::NotWritten, error)
            })?;
            if actual != expected {
                return Err(Error::before(
                    "registered-directory-identity",
                    FailureKind::Authority,
                ));
            }
        }
        let lock = lock_file(regular(&root, LOCK, Creation::Existing)?)?;
        let mut wal = regular(&root, WAL, Creation::Existing)?;
        let mut header = [0; format::HEADER];
        wal.read_exact(&mut header)
            .map_err(|e| Error::native("read-header", Certainty::NotWritten, e))?;
        let id = format::decode_header(&header)?;
        let first_record = match expected {
            OpenExpectation::Directory(_, marker) => marker.map(FirstRecord::Only),
            OpenExpectation::Manifest { ref binding, .. } => {
                if id != binding.task_id {
                    return Err(Error::before("manifest-task-id", FailureKind::Authority));
                }
                Some(FirstRecord::Digest(&binding.digest))
            }
        };
        let mut store = Self::assembled(parent, name, root, lock, wal, id, limits)?;
        store.load(first_record, recovery_bytes)?;
        store.verify()?;
        store
            .wal
            .sync_all()
            .map_err(|e| Error::native("open-wal-sync", Certainty::Unknown, e))?;
        store.refresh_naming("open-root-sync", "open-parent-sync")?;
        store.verify()?;
        Ok(store)
    }
    fn assembled(
        parent: Directory,
        name: OsString,
        root: Directory,
        lock: ExclusiveFile,
        wal: File,
        task_id: [u8; 32],
        limits: Limits,
    ) -> Result<Self, Error> {
        let root_id = identity(root.as_file(), "root-identity")?;
        let lock_id = identity(lock.as_file(), "lock-identity")?;
        let wal_id = identity(&wal, "wal-identity")?;
        let wal_reader = FileReader::from_file(&wal)
            .map_err(|error| Error::native("wal-reader", Certainty::NotWritten, error))?;
        let store = Self {
            parent,
            name,
            root,
            root_id,
            lock,
            lock_id,
            wal,
            wal_id,
            wal_reader,
            naming_sync: None,
            task_id,
            limits,
            scratch: Vec::new(),
            rows: Vec::new(),
            end: format::HEADER as u64,
            repaired_tail: 0,
            pending: None,
            failure: None,
        };
        store.verify()?;
        Ok(store)
    }
    /// Combined native naming-barrier result for the root and its parent.
    /// File and WAL synchronization have separate results.
    #[must_use]
    pub fn directory_sync(&self) -> Option<DirectorySync> {
        self.naming_sync
    }

    /// Seal the prepared object's new child name in the original task root.
    #[cfg(feature = "network")]
    pub(crate) fn sync_prepared_objects(&mut self, objects: DirectorySync) -> Result<(), Error> {
        let root = self.root.sync().map_err(|error| {
            Error::native("prepared-objects-root-sync", Certainty::Unknown, error)
        })?;
        self.naming_sync = self
            .naming_sync
            .map(|sync| sync.combine(root).combine(objects));
        self.verify()
    }
    fn refresh_naming(
        &mut self,
        root_stage: &'static str,
        parent_stage: &'static str,
    ) -> Result<(), Error> {
        let root = self
            .root
            .sync()
            .map_err(|error| Error::native(root_stage, Certainty::Unknown, error))?;
        let parent = self
            .parent
            .sync()
            .map_err(|error| Error::native(parent_stage, Certainty::Unknown, error))?;
        self.naming_sync = Some(match (root, parent) {
            (DirectorySync::Synchronized, DirectorySync::Synchronized) => {
                DirectorySync::Synchronized
            }
            _ => DirectorySync::Unavailable,
        });
        Ok(())
    }
    /// Secure-random persistent task identity; not a wire identifier or authority.
    #[must_use]
    pub const fn task_id(&self) -> &[u8; 32] {
        &self.task_id
    }
    /// Bind the retained first complete record without reading back the WAL.
    pub(crate) fn manifest_binding(&self) -> Option<ManifestBinding> {
        self.rows.first().map(|record| ManifestBinding {
            task_id: self.task_id,
            digest: record.digest,
        })
    }
    #[cfg(feature = "auto-share")]
    pub(crate) const fn wal_capacity(&self) -> u64 {
        self.limits.max_file_bytes
    }
    /// Exactly known accepted records, excluding an uncertain append candidate.
    #[must_use]
    pub fn record_count(&self) -> usize {
        self.rows.len()
    }

    /// Drop the reusable frame allocation while keeping the lock, record
    /// digests and any separate uncertain append candidate.
    #[cfg(feature = "network")]
    pub(crate) fn release_scratch(&mut self) {
        self.scratch = Vec::new();
    }

    /// Read one accepted record through the original FD into the sole reusable
    /// buffer. Missing indices are distinct from real I/O/authority failures.
    /// A later self-consistent rewrite is refused against the original digest.
    /// Failure fences this owner; a previous unknown append keeps its sole frame
    /// and returns its original fence without allocating a second record buffer.
    pub fn read_record(&mut self, index: usize) -> Result<Option<RecordView<'_>>, Error> {
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        let Some(row) = self.rows.get(index).copied() else {
            return Ok(None);
        };
        let result = (|| {
            self.verify()?;
            self.check_length(self.end)?;
            let total = format::record_size(row.body_len)?;
            self.prepare_scratch(total, "read-record-buffer")?;
            self.wal_reader
                .read_exact_at(&mut self.scratch, row.offset)
                .map_err(|error| Error::native("read-record", Certainty::NotWritten, error))?;
            let metadata = format::prefix(
                &self.scratch[..format::RECORD_HEADER],
                row.sequence,
                self.limits,
            )?;
            if metadata != Some((row.kind, row.body_len)) {
                return Err(Error::before(
                    "read-record-metadata-changed",
                    FailureKind::Authority,
                ));
            }
            if format::verify_frame(&self.scratch)? != row.digest {
                return Err(Error::before(
                    "read-record-original-digest",
                    FailureKind::Checksum,
                ));
            }
            self.verify()?;
            self.check_length(self.end)
        })();
        if let Err(error) = result {
            return self.fence(error);
        }
        Ok(Some(RecordView {
            sequence: row.sequence,
            kind: row.kind,
            bytes: &self.scratch[format::RECORD_HEADER..format::RECORD_HEADER + row.body_len],
        }))
    }
    /// The original uncertain candidate, never an implicit successful record.
    #[must_use]
    pub fn pending_record(&self) -> Option<RecordView<'_>> {
        self.pending.as_ref().map(|p| RecordView {
            sequence: p.sequence,
            kind: p.kind,
            bytes: &p.frame[format::RECORD_HEADER..p.frame.len() - format::DIGEST],
        })
    }
    /// A failed append cannot issue any further write on this owner.
    #[must_use]
    pub const fn fenced(&self) -> bool {
        self.failure.is_some()
    }
    /// First original fence cause, shared unchanged with subsequent refusals.
    #[must_use]
    pub fn failure(&self) -> Option<&Error> {
        self.failure.as_ref()
    }
    /// Bytes removed from the sole provably incomplete final frame on reopen.
    #[must_use]
    pub const fn repaired_tail_bytes(&self) -> u64 {
        self.repaired_tail
    }
    /// Check retained-writer and numeric append bounds without allocating or
    /// performing I/O. Physical authority and durability are checked by append.
    pub fn check_append(&self, body_bytes: usize) -> Result<(), Error> {
        self.append_layout(body_bytes).map(|_| ())
    }
    fn append_layout(&self, body_bytes: usize) -> Result<(u64, u64), Error> {
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        if body_bytes > self.limits.max_body_bytes || self.rows.len() == self.limits.max_records {
            return Err(Error::before("append-limits", FailureKind::Limit));
        }
        let sequence = u64::try_from(self.rows.len())
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| Error::before("append-sequence", FailureKind::Limit))?;
        let frame_length = format::record_size(body_bytes)?;
        if frame_length > self.limits.max_scratch_bytes
            || self
                .rows
                .len()
                .checked_add(1)
                .and_then(|count| count.checked_mul(std::mem::size_of::<Record>()))
                .is_none_or(|bytes| bytes > self.limits.max_index_bytes)
        {
            return Err(Error::before("append-memory-limit", FailureKind::Limit));
        }
        let next = self
            .end
            .checked_add(frame_length as u64)
            .filter(|n| *n <= self.limits.max_file_bytes)
            .ok_or_else(|| Error::before("append-file-limit", FailureKind::Limit))?;
        Ok((sequence, next))
    }
    /// Append once, exposing the record only after its actual fsync and physical
    /// authority checks succeed. No retry/replay occurs after an uncertain write.
    pub fn append(&mut self, kind: u16, body: &[u8]) -> Result<u64, Error> {
        self.append_parts(kind, &[body])
    }

    /// Compose the exact candidate directly in Store's bounded frame buffer.
    /// After an uncertain write the Store keeps the candidate without borrowing
    /// the caller's parts or requiring another encoding to inspect it.
    pub(crate) fn append_parts(&mut self, kind: u16, parts: &[&[u8]]) -> Result<u64, Error> {
        let body = format::Body::new(parts)?;
        let (sequence, next) = self.append_layout(body.len())?;
        self.reserve_record("append-index-allocation")?;
        self.prepare_scratch(format::record_size(body.len())?, "append-frame-allocation")?;
        let digest = format::frame(sequence, kind, &body, &mut self.scratch)?;
        if let Err(error) = self.verify().and_then(|()| self.check_length(self.end)) {
            return self.fence(error);
        }
        if let Err(error) = self.wal.seek(SeekFrom::Start(self.end)) {
            return self.fence(Error::native("append-seek", Certainty::NotWritten, error));
        }
        self.pending = Some(Pending {
            sequence,
            kind,
            frame: std::mem::take(&mut self.scratch),
        });
        let result = (|| {
            let frame = &self
                .pending
                .as_ref()
                .ok_or_else(|| Error::before("append-original", FailureKind::Authority))?
                .frame;
            self.wal
                .write_all(frame)
                .map_err(|e| Error::native("append-write", Certainty::Unknown, e))?;
            self.wal
                .sync_all()
                .map_err(|e| Error::native("append-sync", Certainty::Unknown, e))?;
            self.verify()
                .map_err(|e| e.with_certainty(Certainty::Unknown))?;
            self.check_length(next)
                .map_err(|e| e.with_certainty(Certainty::Unknown))?;
            Ok(())
        })();
        if let Err(error) = result {
            return self.fence(error);
        }
        self.rows.push(Record {
            sequence,
            kind,
            offset: self.end,
            body_len: body.len(),
            digest,
        });
        self.end = next;
        if let Some(pending) = self.pending.take() {
            self.scratch = pending.frame;
        }
        Ok(sequence)
    }
    fn fence<T>(&mut self, error: Error) -> Result<T, Error> {
        if let Some(original) = &self.failure {
            return Err(original.clone());
        }
        self.failure = Some(error.clone());
        Err(error)
    }
    fn prepare_scratch(&mut self, total: usize, stage: &'static str) -> Result<(), Error> {
        if total > self.limits.max_scratch_bytes {
            return Err(Error::before(stage, FailureKind::Limit));
        }
        if self.scratch.capacity() < total {
            // No view can coexist with this mutable call. Release the old
            // buffer first, avoiding a hidden old+replacement frame peak.
            self.scratch = Vec::new();
            self.scratch
                .try_reserve_exact(total)
                .map_err(|_| Error::before(stage, FailureKind::Allocation))?;
            if self.scratch.capacity() > self.limits.max_scratch_bytes {
                self.scratch = Vec::new();
                return Err(Error::before(stage, FailureKind::Limit));
            }
        }
        self.scratch.resize(total, 0);
        Ok(())
    }
    fn reserve_record(&mut self, stage: &'static str) -> Result<(), Error> {
        if self.rows.len() < self.rows.capacity() {
            return Ok(());
        }
        let size = std::mem::size_of::<Record>();
        let old = self
            .rows
            .capacity()
            .checked_mul(size)
            .ok_or_else(|| Error::before(stage, FailureKind::Limit))?;
        let available = self
            .limits
            .max_index_bytes
            .checked_sub(old)
            .ok_or_else(|| Error::before(stage, FailureKind::Limit))?;
        let target = self
            .rows
            .capacity()
            .max(2)
            .saturating_mul(2)
            .min(self.limits.max_records)
            .min(available / size);
        if target <= self.rows.len() {
            return Err(Error::before(stage, FailureKind::Limit));
        }
        let mut replacement = Vec::new();
        replacement
            .try_reserve_exact(target)
            .map_err(|_| Error::before(stage, FailureKind::Allocation))?;
        if replacement
            .capacity()
            .checked_mul(size)
            .is_none_or(|bytes| bytes > available)
        {
            return Err(Error::before(stage, FailureKind::Limit));
        }
        replacement.extend_from_slice(&self.rows);
        self.rows = replacement;
        Ok(())
    }
    fn check_length(&self, expected: u64) -> Result<(), Error> {
        let actual = self
            .wal
            .metadata()
            .map_err(|e| Error::native("wal-length", Certainty::NotWritten, e))?
            .len();
        if actual != expected {
            return Err(Error::before("wal-length-changed", FailureKind::Authority));
        }
        Ok(())
    }
    pub(crate) fn verify(&self) -> Result<(), Error> {
        self.root.validate_private().map_err(|error| {
            Error::new(
                "directory-privacy",
                FailureKind::Authority,
                Certainty::NotWritten,
                Some(error),
            )
        })?;
        if private_regular(self.lock.as_file(), "lock-shape")? != self.lock_id
            || private_regular(&self.wal, "wal-shape")? != self.wal_id
        {
            return Err(Error::before("retained-authority", FailureKind::Authority));
        }
        for (directory, name, original) in [
            (&self.parent, self.name.as_os_str(), self.root_id),
            (&self.root, OsStr::new(LOCK), self.lock_id),
            (&self.root, OsStr::new(WAL), self.wal_id),
        ] {
            let named = directory
                .entry_info(name)
                .map_err(|error| Error::native("name-authority", Certainty::NotWritten, error))?;
            let actual = match named {
                gnunet_native::filesystem::EntryInfo::File(info)
                | gnunet_native::filesystem::EntryInfo::Directory(info) => info.identity,
                gnunet_native::filesystem::EntryInfo::Other => {
                    return Err(Error::before("replaced-authority", FailureKind::Authority));
                }
            };
            if actual != original {
                return Err(Error::before("replaced-authority", FailureKind::Authority));
            }
        }
        let mut header = [0; format::HEADER];
        self.wal_reader
            .read_exact_at(&mut header, 0)
            .map_err(|error| {
                Error::native("header-authority-read", Certainty::NotWritten, error)
            })?;
        if header != format::header(&self.task_id) {
            return Err(Error::before(
                "header-authority-changed",
                FailureKind::Authority,
            ));
        }
        Ok(())
    }
    fn load(
        &mut self,
        mut first_record: Option<FirstRecord<'_>>,
        recovery_bytes: Option<&mut u64>,
    ) -> Result<(), Error> {
        let length = self
            .wal
            .metadata()
            .map_err(|e| Error::native("load-length", Certainty::NotWritten, e))?
            .len();
        if length < format::HEADER as u64 || length > self.limits.max_file_bytes {
            return Err(Error::before("load-file-limit", FailureKind::Limit));
        }
        if let Some(FirstRecord::Only(marker)) = &first_record
            && length - format::HEADER as u64 != format::record_size(marker.body.len())? as u64
        {
            return Err(Error::before("marker-file-length", FailureKind::Authority));
        }
        if let Some(remaining) = recovery_bytes {
            *remaining = remaining
                .checked_sub(length)
                .ok_or_else(|| Error::before("load-group-limit", FailureKind::Limit))?;
        }
        while self.end < length {
            self.verify()?;
            self.check_length(length)?;
            let remaining = length - self.end;
            let sequence = u64::try_from(self.rows.len())
                .ok()
                .and_then(|n| n.checked_add(1))
                .ok_or_else(|| Error::before("load-sequence", FailureKind::Limit))?;
            let head_len = usize::try_from(remaining.min(format::RECORD_HEADER as u64))
                .map_err(|_| Error::before("load-header-length", FailureKind::Limit))?;
            let mut head = [0; format::RECORD_HEADER];
            self.wal_reader
                .read_exact_at(&mut head[..head_len], self.end)
                .map_err(|e| Error::native("load-record-header", Certainty::NotWritten, e))?;
            let Some((kind, body_len)) = format::prefix(&head[..head_len], sequence, self.limits)?
            else {
                break;
            };
            let total = format::record_size(body_len)?;
            if self
                .end
                .checked_add(total as u64)
                .is_none_or(|end| end > self.limits.max_file_bytes)
            {
                return Err(Error::before(
                    "load-declared-file-limit",
                    FailureKind::Limit,
                ));
            }
            if remaining < total as u64 {
                let present = usize::try_from(remaining)
                    .map_err(|_| Error::before("load-partial-length", FailureKind::Limit))?;
                self.prepare_scratch(present, "load-partial-allocation")?;
                self.scratch[..format::RECORD_HEADER].copy_from_slice(&head);
                self.wal_reader
                    .read_exact_at(
                        &mut self.scratch[format::RECORD_HEADER..],
                        self.end + format::RECORD_HEADER as u64,
                    )
                    .map_err(|e| Error::native("load-partial-body", Certainty::NotWritten, e))?;
                format::verify_incomplete_frame(&self.scratch, body_len)?;
                break;
            }
            if self.rows.len() == self.limits.max_records {
                return Err(Error::before("load-record-limit", FailureKind::Limit));
            }
            self.reserve_record("load-index-allocation")?;
            self.prepare_scratch(total, "load-frame-allocation")?;
            self.scratch[..format::RECORD_HEADER].copy_from_slice(&head);
            self.wal_reader
                .read_exact_at(
                    &mut self.scratch[format::RECORD_HEADER..],
                    self.end + format::RECORD_HEADER as u64,
                )
                .map_err(|e| Error::native("load-record-body", Certainty::NotWritten, e))?;
            let digest = format::verify_frame(&self.scratch)?;
            if first_record
                .take()
                .is_some_and(|expected| !expected.matches(kind, &self.scratch, &digest))
            {
                return Err(Error::before(
                    "first-record-binding",
                    FailureKind::Authority,
                ));
            }
            self.verify()?;
            self.check_length(length)?;
            self.rows.push(Record {
                sequence,
                kind,
                offset: self.end,
                body_len,
                digest,
            });
            self.end += total as u64;
        }
        if first_record.is_some() {
            return Err(Error::before(
                "manifest-record-missing",
                FailureKind::Authority,
            ));
        }
        if self.end < length {
            self.repair_tail(length)
        } else {
            self.check_length(length)
        }
    }
    fn repair_tail(&mut self, original_length: u64) -> Result<(), Error> {
        self.verify()?;
        self.check_length(original_length)?;
        self.wal
            .set_len(self.end)
            .map_err(|e| Error::native("repair-truncate", Certainty::Unknown, e))?;
        self.wal
            .sync_all()
            .map_err(|e| Error::native("repair-sync", Certainty::Unknown, e))?;
        self.repaired_tail = original_length - self.end;
        Ok(())
    }
}
#[derive(Clone, Copy)]
enum Creation {
    New,
    Existing,
}
fn child(parent: &File, name: &OsStr) -> Result<(Directory, OsString), Error> {
    let raw = name.as_encoded_bytes();
    if raw.is_empty() || raw.contains(&0) || raw.contains(&b'/') || matches!(raw, b"." | b"..") {
        return Err(Error::before("task-child-name", FailureKind::Malformed));
    }
    let parent = Directory::from_file(parent)
        .map_err(|error| Error::native("task-child-parent", Certainty::NotWritten, error))?;
    Ok((parent, name.to_os_string()))
}
fn parent(path: &Path) -> Result<(Directory, OsString), Error> {
    let name = path
        .file_name()
        .filter(|n| !n.is_empty())
        .ok_or_else(|| Error::before("task-directory-name", FailureKind::Malformed))?
        .to_os_string();
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(Error::before("task-directory-nul", FailureKind::Malformed));
    }
    let selected = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let selected = fs::canonicalize(selected)
        .map_err(|error| Error::native("parent-resolve", Certainty::NotWritten, error))?;
    let parent = Directory::open(&selected)
        .map_err(|error| Error::native("parent-open", Certainty::NotWritten, error))?;
    Ok((parent, name))
}
fn regular(root: &Directory, name: &str, creation: Creation) -> Result<File, Error> {
    let file = match creation {
        Creation::New => root.create_private_file(OsStr::new(name)),
        Creation::Existing => root.open_file_for_update(OsStr::new(name)),
    }
    .map_err(|error| Error::native("regular-open", Certainty::NotWritten, error))?;
    private_regular(&file, "regular-file-shape")?;
    Ok(file)
}
fn private_regular(file: &File, stage: &'static str) -> Result<FileIdentity, Error> {
    private_single_file_identity(file).map_err(|error| {
        Error::new(
            stage,
            FailureKind::Authority,
            Certainty::NotWritten,
            Some(error),
        )
    })
}
fn lock_file(file: File) -> Result<ExclusiveFile, Error> {
    ExclusiveFile::try_lock(file).map_err(|error| {
        let kind = match &error {
            std::fs::TryLockError::WouldBlock => FailureKind::Locked,
            std::fs::TryLockError::Error(_) => FailureKind::Io,
        };
        Error::new(
            "writer-lock",
            kind,
            Certainty::NotWritten,
            Some(io::Error::from(error)),
        )
    })
}
fn identity(file: &File, stage: &'static str) -> Result<FileIdentity, Error> {
    FileIdentity::of(file).map_err(|error| Error::native(stage, Certainty::NotWritten, error))
}
