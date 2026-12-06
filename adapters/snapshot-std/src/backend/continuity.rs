//! An original namespace and the last verified image, without a retained lease.
use super::{
    Body, Committed, Directory, DirectoryBarrier, Error, Failure, FileIdentity, HeldFile, Limits,
    Loaded, Namespace, Store, failure, image,
    initialize::{Location, Root},
    os,
};
use std::{ffi::OsStr, mem::DropGuard, path::Path, sync::Arc};

/// Tracks one live sequence of durable update transactions. Between updates it
/// keeps only the original namespace handles and the last verified image stamp.
/// It does not hold the writer lock or establish ancestry of an unseen later
/// generation, and it does not provide rollback detection across process restarts.
#[derive(Default)]
pub struct Continuity(Option<Anchor>);

pub(super) struct Anchor {
    _directory: Directory,
    marker: HeldFile,
    writer: HeldFile,
    directory_id: FileIdentity,
    namespace: Namespace,
    image: Option<image::Stamp>,
}

impl Anchor {
    pub(super) fn qualify_directory(
        &self,
        namespace: Namespace,
        identity: FileIdentity,
    ) -> Result<(), Failure> {
        if self.namespace != namespace || self.directory_id != identity {
            return Err(failure("continuity-directory", Error::Stale, None));
        }
        Ok(())
    }

    pub(super) fn qualify_marker(&self, marker: &HeldFile) -> Result<(), Failure> {
        if self.marker.identity != marker.identity {
            return Err(failure("continuity-marker", Error::Stale, None));
        }
        Ok(())
    }

    pub(super) fn qualify_writer(&self, identity: FileIdentity) -> Result<(), Failure> {
        if self.writer.identity != identity {
            return Err(failure("continuity-writer", Error::Stale, None));
        }
        Ok(())
    }

    pub(super) fn qualify_image(&self, current: image::Stamp) -> Result<(), Failure> {
        if self.image.is_some_and(|previous| {
            current.generation < previous.generation
                || (current.generation == previous.generation && current != previous)
        }) {
            return Err(failure("continuity-image", Error::Stale, None));
        }
        Ok(())
    }
}

/// A single update to the recovered generation under the original writer lease.
pub struct Update<'a>(&'a mut Store);

impl Update<'_> {
    /// Commit one replacement of the recovered image.
    pub fn commit(self, body: impl Into<Body>) -> Result<Committed, Arc<Failure>> {
        self.0.commit(self.0.generation(), body)
    }
}

impl Continuity {
    /// Whether an original namespace has been recovered by this instance.
    #[must_use]
    pub const fn is_bound(&self) -> bool {
        self.0.is_some()
    }

    /// Open the selected durable store and run one synchronous transaction.
    /// After binding, this never provisions a missing namespace or lock.
    /// The callback can decline to commit; subsequent opens still use the
    /// image observed here. A first callback that creates the directory must
    /// commit its initial image before continued opens can succeed.
    pub fn with_durable<T>(
        &mut self,
        namespace: Namespace,
        directory: &Path,
        limits: Limits,
        update: impl FnOnce(Update<'_>, Loaded) -> T,
    ) -> Result<T, Failure> {
        self.with_store(
            namespace,
            Location::Direct(directory, DirectoryBarrier::Require),
            limits,
            update,
        )
    }

    /// Like [Self::with_durable], with the managed ancestors of
    /// [Store::open_durable_with_provisioning].
    pub fn with_provisioning<T>(
        &mut self,
        namespace: Namespace,
        root: &Path,
        directory: &Path,
        limits: Limits,
        update: impl FnOnce(Update<'_>, Loaded) -> T,
    ) -> Result<T, Failure> {
        self.with_store(
            namespace,
            Location::DurableUnder {
                root: Root::Provisionable(root),
                directory,
            },
            limits,
            update,
        )
    }

    fn with_store<T>(
        &mut self,
        namespace: Namespace,
        location: Location<'_>,
        limits: Limits,
        update: impl FnOnce(Update<'_>, Loaded) -> T,
    ) -> Result<T, Failure> {
        let (store, loaded) = Store::open_body(namespace, location, limits, self.0.as_ref())?;
        let writer = if self.is_bound() {
            None
        } else {
            // Open an independent handle. Duplicating the locked handle could
            // retain the native lease if explicit unlock failed.
            let writer = HeldFile::qualify(
                store
                    .dir
                    .open_file(OsStr::new(namespace.lock()))
                    .map_err(|error| os("continuity-hold-writer", error))?,
                "continuity-writer-policy",
            )?;
            if writer.identity != store.lock_id {
                return Err(failure("continuity-writer", Error::Stale, None));
            }
            Some(writer)
        };
        let mut store = DropGuard::new(store, |store| {
            if let Some(writer) = writer {
                self.0 = Some(Anchor {
                    _directory: store.dir,
                    marker: store.marker,
                    writer,
                    directory_id: store.dir_id,
                    namespace: store.namespace,
                    image: store.image_stamp,
                });
            } else if let Some(anchor) = &mut self.0 {
                anchor.image = store.image_stamp;
            }
        });
        Ok(update(Update(&mut store), loaded))
    }
}
