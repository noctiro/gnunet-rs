//! Independent marker-qualified snapshots with one original writer lease.
//! Service codecs, business state and IPC stay outside this adapter.
mod body;
mod commit;
mod continuity;
mod failure;
mod image;
mod initialize;
mod namespace;
mod open;
mod selection;
#[cfg(test)]
mod tests;

pub use body::Body;
pub use continuity::{Continuity, Update};
pub use failure::{Exposure, Failure};
use failure::{failure, os};
pub use gnunet_native::DirectorySync;
use gnunet_native::filesystem::{
    Directory, ExclusiveFile, FileIdentity, private_single_file_identity,
};
use gnunet_types::Error;
pub use image::RecoveryBody;
pub use namespace::Namespace;
pub use selection::{ObjectId, ObjectLimits, SnapshotCut};
use std::{fs::File, io, mem::DropGuard, path::PathBuf, sync::Arc};
use zeroize::Zeroizing;

const HEADER: usize = 88;

#[derive(Clone, Copy)]
enum DirectoryBarrier {
    Observe,
    Require,
}

impl DirectoryBarrier {
    fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::Observe, Self::Observe) => Self::Observe,
            _ => Self::Require,
        }
    }

    fn check(
        self,
        observed: DirectorySync,
        stage: &'static str,
        reason: Error,
    ) -> Result<(), Failure> {
        match (self, observed) {
            (Self::Require, DirectorySync::Unavailable) => Err(failure(stage, reason, None)),
            _ => Ok(()),
        }
    }
}
/// Limits for the supplied checkpoint, before adding backend envelope metadata.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum serialized body, including all names/key bytes and core metadata.
    pub body_bytes: usize,
}
impl Limits {
    /// Largest configurable checkpoint body, excluding backend metadata.
    pub const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            body_bytes: 4 * 1024 * 1024,
        }
    }
}
/// Only actual recovery creates this value. The body is never logged or cloned.
pub struct Loaded<T = Zeroizing<Vec<u8>>> {
    state: OpenState,
    body: T,
}
struct OpenState {
    namespace: Namespace,
    created_directory: bool,
    generation: u64,
    recovered_temporaries: usize,
    directory_sync: DirectorySync,
}
impl<T> Loaded<T> {
    /// Combined naming barriers observed for the store and its parent during recovery.
    #[must_use]
    pub const fn directory_sync(&self) -> DirectorySync {
        self.state.directory_sync
    }

    /// Whether this exact open created the private directory. A marked directory
    /// with no canonical image is not a newly created store.
    #[must_use]
    pub const fn created_directory(&self) -> bool {
        self.state.created_directory
    }
    /// Actual qualified source namespace; check before interpreting its body.
    #[must_use]
    pub const fn namespace(&self) -> Namespace {
        self.state.namespace
    }

    /// Actual stored committed generation; 0 means no prior canonical image.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.state.generation
    }
    /// Metadata count of safely retired pre-publication owned temporaries.
    #[must_use]
    pub const fn recovered_temporaries(&self) -> usize {
        self.state.recovered_temporaries
    }
    /// Transfer the recovered bytes or decoded value to the caller.
    #[must_use]
    pub fn into_body(self) -> T {
        self.body
    }
}
/// Actual successful original snapshot replacement. Constructor is private.
#[derive(Clone, Copy, Debug)]
pub struct Committed {
    namespace: Namespace,
    generation: u64,
    directory_sync: DirectorySync,
}
impl Committed {
    /// Actual native naming-barrier result, separate from file flush and readback.
    #[must_use]
    pub const fn directory_sync(self) -> DirectorySync {
        self.directory_sync
    }

    /// Namespace of the actual original snapshot publication.
    #[must_use]
    pub const fn namespace(self) -> Namespace {
        self.namespace
    }

    /// Generation that reached native replacement, file flush and exact readback.
    #[must_use]
    pub const fn generation(self) -> u64 {
        self.generation
    }
}

/// Held original private single-link file, never an identity-only capability.
struct HeldFile {
    file: File,
    identity: FileIdentity,
}
impl HeldFile {
    fn qualify(file: File, stage: &'static str) -> Result<Self, Failure> {
        let identity = private_single_file_identity(&file).map_err(|error| os(stage, error))?;
        Ok(Self { file, identity })
    }
    fn qualify_created(
        file: File,
        stage: &'static str,
        rollback: impl FnOnce(&File) -> io::Result<()>,
    ) -> Result<Self, Failure> {
        let mut cleanup = None;
        let pending = DropGuard::new(file, |file| cleanup = rollback(&file).err());
        match private_single_file_identity(&pending) {
            Ok(identity) => Ok(Self {
                file: DropGuard::dismiss(pending),
                identity,
            }),
            Err(cause) => {
                drop(pending);
                let mut failure = os(stage, cause);
                failure.cleanup = cleanup;
                Err(failure)
            }
        }
    }
    fn validate(&self, stage: &'static str) -> Result<(), Failure> {
        if private_single_file_identity(&self.file).map_err(|error| os(stage, error))?
            != self.identity
        {
            return Err(failure(stage, Error::OutcomeUnknown, None));
        }
        Ok(())
    }
}
/// Qualified namespace with one native exclusive writer. Original handles fence
/// directory, marker, lock and canonical image. No long-lived secret cache exists.
pub struct Store {
    namespace: Namespace,
    directory: PathBuf,
    dir: Directory,
    dir_id: FileIdentity,
    marker: HeldFile,
    lock: ExclusiveFile,
    lock_id: FileIdentity,
    image: Option<HeldFile>,
    pending: Option<HeldFile>,
    image_stamp: Option<image::Stamp>,
    image_body_limit: usize,
    selection: Option<selection::Selection>,
    barrier: DirectoryBarrier,
    failure: Option<Arc<Failure>>,
}
impl Store {
    /// Original selected namespace; immutable for this writer's lifetime.
    #[must_use]
    pub const fn namespace(&self) -> Namespace {
        self.namespace
    }
    /// Actual committed generation, never an admitted-write count.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        match self.image_stamp {
            Some(stamp) => stamp.generation.get(),
            None => 0,
        }
    }
    /// Exact retained first failure, shared with the completion owner.
    #[must_use]
    pub fn failure(&self) -> Option<&Arc<Failure>> {
        self.failure.as_ref()
    }
}
