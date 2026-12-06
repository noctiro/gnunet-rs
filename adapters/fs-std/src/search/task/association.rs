//! The search owns the association. The download owns its data and lifecycle.
use super::{Cause, DownloadKey, DownloadSelection, ModelError, append, codec, model};
use crate::{
    FileIdentity,
    durable::{self, RootMode, SearchOrigin, SearchRoot, store},
    network::{FetchTarget, tree_download::TreeDownloadOptions},
};
use gnunet_fs::Uri;
use gnunet_native::{filesystem::Directory, os_bytes};
use gnunet_types::Error as ProtocolError;
use std::{
    fmt, io,
    path::{Path, PathBuf},
    sync::Arc,
};

pub(super) const MAX_PATH_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Link {
    pub(super) result: [u8; 64],
    pub(super) path: PathBuf,
    pub(super) physical: FileIdentity,
    pub(super) manifest: store::ManifestBinding,
}

impl Link {
    pub(super) fn new(
        result: [u8; 64],
        path: PathBuf,
        physical: FileIdentity,
        manifest: store::ManifestBinding,
    ) -> Result<Self, ModelError> {
        if !path.is_absolute() || path.as_os_str().as_encoded_bytes().contains(&0) {
            return Err(ModelError::Binding);
        }
        if os_bytes::encode(path.as_os_str()).len() > MAX_PATH_BYTES {
            return Err(ModelError::Limit);
        }
        Ok(Self {
            result,
            path,
            physical,
            manifest,
        })
    }

    pub(super) const INDEX_BYTES: usize =
        size_of::<Self>() + size_of::<[u8; 64]>() + size_of::<[u8; 32]>();

    pub(super) fn retained_bytes(&self) -> usize {
        // Both indices own a key; the Link owns the native path by value.
        self.path.as_os_str().as_encoded_bytes().len() + Self::INDEX_BYTES
    }
}

/// Immutable destination and retrieval policy for a selected durable download.
pub struct DownloadPlan<'path> {
    /// Absolute or caller-relative directory for the independent download WAL.
    pub task_directory: &'path Path,
    /// Path anchored to the explicit output directory attached before running.
    pub destination: &'path Path,
    /// Whole/selected regular-file range or recursive directory traversal.
    pub mode: RootMode,
    /// Original download and traversal policy, without a persisted deadline.
    pub options: TreeDownloadOptions,
    /// Limits for this independent download journal.
    pub storage: store::Limits,
}

/// An independent search WAL, download WAL or native authority refusal.
#[derive(Debug)]
pub enum AssociationError {
    /// The originating task or its association log refused the operation.
    Search(Cause),
    /// The download's preparation or exact reopen failed.
    Download(Box<durable::Failure>),
    /// The selected download's manifest or status was unavailable.
    DownloadState(durable::Cause),
    /// The caller's chosen task directory could not be captured.
    Directory(io::Error),
}

impl fmt::Display for AssociationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Search(error) => error.fmt(f),
            Self::Download(error) => error.fmt(f),
            Self::DownloadState(error) => error.fmt(f),
            Self::Directory(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for AssociationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Search(error) => Some(error),
            Self::Download(error) => Some(error),
            Self::DownloadState(error) => Some(error),
            Self::Directory(error) => Some(error),
        }
    }
}

impl From<Cause> for AssociationError {
    fn from(error: Cause) -> Self {
        Self::Search(error)
    }
}

impl DownloadSelection {
    /// Prepare a standalone download journal for this exact result. Output is
    /// attached and run separately. The same prepared task can be registered
    /// with its original search after an interrupted association append.
    pub fn prepare_download(
        &self,
        mut plan: DownloadPlan<'_>,
    ) -> Result<durable::Task, AssociationError> {
        let peer = self.target.peer();
        let transfer = &mut plan.options.transfer;
        if transfer.target != [0; 32] && transfer.target != peer {
            return Err(Cause::Protocol(ProtocolError::InvalidInput).into());
        }
        transfer.target = peer;
        let root = match self.target {
            FetchTarget::Content(content) => content.uri(),
            FetchTarget::Location(location) => Uri::Location(location),
        };
        durable::Task::prepare_associated(
            plan.task_directory,
            plan.destination,
            root,
            plan.mode,
            plan.options,
            plan.storage,
            SearchRoot::new(origin(self.key()), Arc::clone(&self.metadata)),
        )
        .map_err(AssociationError::Download)
    }
}

/// Access to one search journal's associated downloads. A live callback can
/// open or prepare a child; the returned task owns its output and execution.
pub struct Downloads<'task> {
    pub(super) store: &'task mut store::Store,
    pub(super) state: &'task mut model::State,
}

/// The exact child occupying a result's slot when the link was inspected.
#[derive(Clone, Copy)]
pub struct DownloadLink {
    key: DownloadKey,
    manifest: store::ManifestBinding,
}

impl DownloadLink {
    /// The original child journal identifier.
    #[must_use]
    pub const fn child_id(self) -> [u8; 32] {
        self.manifest.task_id
    }
}

impl Downloads<'_> {
    /// Create and link an independent download. No output is attached. If
    /// linking fails after preparation, the named download remains standalone
    /// and can be opened explicitly after checking the search journal.
    pub fn create(
        &mut self,
        selection: &DownloadSelection,
        plan: DownloadPlan<'_>,
    ) -> Result<durable::Task, AssociationError> {
        let key = selection.key();
        self.check_key(key)?;
        self.check_writable()?;
        if self.open(key, plan.storage)?.is_some() {
            return Err(Cause::Protocol(ProtocolError::Conflict).into());
        }
        self.state
            .check_link(&key.result, Link::INDEX_BYTES)
            .map_err(Cause::from)?;
        self.store
            .check_append(codec::MIN_LINK_BYTES)
            .map_err(Cause::from)?;
        let path = plan.task_directory;
        let download = selection.prepare_download(plan)?;
        self.register(selection, path, &download)?;
        Ok(download)
    }

    /// Register the exact prepared download with its original search result.
    /// Repeating the same link is harmless. Another child cannot replace it.
    pub fn register(
        &mut self,
        selection: &DownloadSelection,
        path: impl AsRef<Path>,
        download: &durable::Task,
    ) -> Result<(), AssociationError> {
        let key = selection.key();
        self.check_key(key)?;
        self.check_writable()?;
        require_origin(download, key)?;
        if cancelled(download)? {
            return Err(Cause::Protocol(ProtocolError::Closed).into());
        }
        let path = std::fs::canonicalize(path).map_err(AssociationError::Directory)?;
        let directory = Directory::open(&path).map_err(AssociationError::Directory)?;
        let physical =
            FileIdentity::of(directory.as_file()).map_err(AssociationError::Directory)?;
        if physical
            != download
                .directory_identity()
                .map_err(AssociationError::Directory)?
        {
            return Err(Cause::Model(ModelError::Binding).into());
        }
        let link = Link::new(
            key.result,
            path,
            physical,
            download
                .manifest_binding()
                .map_err(AssociationError::DownloadState)?,
        )
        .map_err(Cause::from)?;
        if self.state.associations.get(&link.result) == Some(&link) {
            return Ok(());
        }
        append(self.store, self.state, model::Event::Link(link))?;
        Ok(())
    }

    /// Inspect a link without opening the child's journal or copying metadata.
    pub fn linked(&self, key: DownloadKey) -> Result<Option<DownloadLink>, AssociationError> {
        self.check_key(key)?;
        self.check_store()?;
        Ok(self
            .state
            .associations
            .get(&key.result)
            .map(|link| DownloadLink {
                key,
                manifest: link.manifest,
            }))
    }

    /// Open the exact linked download after revalidating the result. No output
    /// or runtime is started. Durable child cancellation releases its slot;
    /// any remaining output cleanup stays with the standalone child task.
    pub fn open(
        &mut self,
        key: DownloadKey,
        limits: store::Limits,
    ) -> Result<Option<durable::Task>, AssociationError> {
        self.check_key(key)?;
        self.check_store()?;
        let Some(link) = self.state.associations.get(&key.result) else {
            return Ok(None);
        };
        let download =
            durable::Task::open_associated_exact(&link.path, limits, link.physical, link.manifest)
                .map_err(AssociationError::Download)?;
        require_origin(&download, key)?;
        if cancelled(&download)? {
            self.detach(DownloadLink {
                key,
                manifest: link.manifest,
            })?;
            return Ok(None);
        }
        Ok(Some(download))
    }

    /// Release the inspected slot without reopening, cancelling or deleting
    /// its child. This also lets a caller abandon an unavailable child. A
    /// stale link cannot detach a later download for the same result.
    pub fn detach(&mut self, download: DownloadLink) -> Result<(), AssociationError> {
        let DownloadLink { key, manifest } = download;
        self.check_key(key)?;
        self.check_store()?;
        let Some(link) = self.state.associations.get(&key.result) else {
            return Ok(());
        };
        if link.manifest != manifest {
            return Err(Cause::Protocol(ProtocolError::Stale).into());
        }
        append(
            self.store,
            self.state,
            model::Event::Unlink {
                result: key.result,
                child: link.manifest.task_id,
            },
        )?;
        Ok(())
    }

    fn check_key(&self, key: DownloadKey) -> Result<(), Cause> {
        if key.search != *self.store.task_id() {
            return Err(ProtocolError::Stale.into());
        }
        Ok(())
    }

    fn check_writable(&self) -> Result<(), Cause> {
        if self.state.phase.detaches_downloads() {
            return Err(ProtocolError::Closed.into());
        }
        self.check_store()
    }

    fn check_store(&self) -> Result<(), Cause> {
        if let Some(error) = self.store.failure() {
            return Err(Cause::Storage(error.clone()));
        }
        Ok(())
    }
}

fn cancelled(download: &durable::Task) -> Result<bool, AssociationError> {
    let status = download.status().map_err(AssociationError::DownloadState)?;
    Ok(matches!(
        status.phase,
        durable::Phase::CancelRequested | durable::Phase::Cancelled
    ))
}

fn origin(key: DownloadKey) -> SearchOrigin {
    SearchOrigin {
        search: key.search,
        result: key.result,
    }
}

fn require_origin(download: &durable::Task, key: DownloadKey) -> Result<(), AssociationError> {
    if download
        .search_origin()
        .map_err(AssociationError::DownloadState)?
        != Some(origin(key))
    {
        return Err(Cause::Model(ModelError::Binding).into());
    }
    Ok(())
}
