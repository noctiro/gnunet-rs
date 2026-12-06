//! Recovery, original-object fences and recognized pending-file retirement.
use super::*;
use gnunet_native::filesystem::publication;
use initialize::{Location, Root};
use std::{ffi::OsStr, io, path::Path};

struct OriginalImage<'a> {
    directory: &'a Directory,
    name: &'a OsStr,
    file: &'a mut File,
    header: image::Header,
}

impl OriginalImage<'_> {
    fn sync(&self) -> Result<DirectorySync, Failure> {
        publication::sync_original(self.directory, self.name, self.file)
            .map_err(|error| os("recovery-image-sync", error))?;
        self.directory
            .sync()
            .map_err(|error| os("recovery-directory-sync", error))
    }

    fn load(self) -> Result<(Zeroizing<Vec<u8>>, DirectorySync), Failure> {
        let directory_sync = self.sync()?;
        let body = image::load(self.directory, self.name, self.file, &self.header)?;
        Ok((body, directory_sync))
    }

    fn decode<T>(
        self,
        decode: impl FnOnce(&mut RecoveryBody<'_>) -> T,
    ) -> Result<(T, DirectorySync), Failure> {
        let directory_sync = self.sync()?;
        let body = image::decode(self.directory, self.name, self.file, &self.header, decode)?;
        Ok((body, directory_sync))
    }
}

impl Store {
    /// Create a complete private namespace or reopen its exact marked directory.
    /// Parents must exist; existing unmarked/foreign directories are unchanged.
    pub fn open(
        namespace: Namespace,
        directory: impl AsRef<Path>,
        limits: Limits,
    ) -> Result<(Self, Loaded), Failure> {
        Self::open_body(
            namespace,
            Location::Direct(directory.as_ref(), DirectoryBarrier::Observe),
            limits,
            None,
        )
    }

    /// Open a snapshot whose recovery and every future commit require native naming barriers.
    ///
    /// The caller provides an absolute path with an existing, durable parent. The store verifies
    /// synchronization of that parent's snapshot-directory name and of the snapshot
    /// names inside it. This does not establish durability of ancestors or device caches.
    ///
    /// # Errors
    /// Refuses unavailable naming barriers with `Unsupported` at open. A later
    /// loss after replacement is an unknown outcome and fences the writer.
    pub fn open_durable(
        namespace: Namespace,
        directory: impl AsRef<Path>,
        limits: Limits,
    ) -> Result<(Self, Loaded), Failure> {
        Self::open_body(
            namespace,
            Location::Direct(directory.as_ref(), DirectoryBarrier::Require),
            limits,
            None,
        )
    }

    /// Open a durable snapshot below an existing, stable namespace root.
    ///
    /// Both paths are absolute. Existing directories below `base` must qualify
    /// as namespaces, and missing intermediates are created privately. The store
    /// synchronizes every parent name below `base`, including existing names.
    /// The caller provides a durable path to `base` and excludes administrative
    /// changes to the selected namespace while it is in use.
    ///
    /// # Errors
    /// Rejects an invalid path or unqualified directory. Barrier and transaction
    /// failures follow [`Self::open_durable`].
    pub fn open_durable_under(
        namespace: Namespace,
        base: &Path,
        directory: &Path,
        limits: Limits,
    ) -> Result<(Self, Loaded), Failure> {
        Self::open_body(
            namespace,
            Location::DurableUnder {
                root: Root::Existing(base),
                directory,
            },
            limits,
            None,
        )
    }

    /// Open a durable snapshot in a root the caller can provision or supply.
    ///
    /// If the root's parent qualifies as a namespace, include the root name in
    /// every synchronization, even when it already exists. Otherwise the
    /// caller provides an existing, durable root. The root's parent must exist.
    ///
    /// # Errors
    /// Rejects invalid paths, unqualified directories and failed barriers as in
    /// [`Self::open_durable_under`]. A failed transaction never retries at a different root.
    pub fn open_durable_with_provisioning(
        namespace: Namespace,
        root: &Path,
        directory: &Path,
        limits: Limits,
    ) -> Result<(Self, Loaded), Failure> {
        Self::open_body(
            namespace,
            Location::DurableUnder {
                root: Root::Provisionable(root),
                directory,
            },
            limits,
            None,
        )
    }

    pub(super) fn open_body(
        namespace: Namespace,
        location: Location<'_>,
        limits: Limits,
        anchor: Option<&continuity::Anchor>,
    ) -> Result<(Self, Loaded), Failure> {
        let (store, loaded) =
            Self::open_image(namespace, location, limits, None, anchor, |image, _| {
                image.load()
            })?;
        Ok((
            store,
            Loaded {
                state: loaded.state,
                body: loaded.body.unwrap_or_default(),
            },
        ))
    }

    /// Recover directly into caller-owned state using bounded scratch storage.
    ///
    /// The decoder runs only when an image exists, during readback of the held
    /// file. Treat its input and result as provisional: only a successful open
    /// establishes the checksum, original file and namespace fences. The store
    /// checks unread bytes too, so an operation can skip interpreting the body.
    ///
    /// # Errors
    /// Returns the original storage failure before reporting a decoder error.
    pub fn open_decoded<T, E: From<Failure>>(
        namespace: Namespace,
        directory: impl AsRef<Path>,
        limits: Limits,
        decode: impl FnOnce(&mut RecoveryBody<'_>) -> Result<T, E>,
    ) -> Result<(Self, Loaded<Option<T>>), E> {
        let (store, loaded) = Self::open_image(
            namespace,
            Location::Direct(directory.as_ref(), DirectoryBarrier::Observe),
            limits,
            None,
            None,
            |image, _| image.decode(decode),
        )?;
        Ok((
            store,
            Loaded {
                state: loaded.state,
                body: loaded.body.transpose()?,
            },
        ))
    }

    /// Recover a streaming checkpoint and its verified immutable object directory.
    /// The decoder sees only the checkpoint bytes. The native store opens object
    /// names only after the root's full readback succeeds.
    ///
    /// # Errors
    /// Refuses a malformed root, a missing or changed selected object, an
    /// unqualified directory or a decoder error. Root storage errors have priority
    /// over errors from the provisional decoder.
    pub fn open_selected_decoded<T, E: From<Failure>>(
        namespace: Namespace,
        directory: impl AsRef<Path>,
        limits: Limits,
        object_limits: ObjectLimits,
        decode: impl FnOnce(&mut RecoveryBody<'_>) -> Result<T, E>,
    ) -> Result<(Self, Loaded<Option<T>>), E> {
        let selection = selection::Selection::new(limits.body_bytes, object_limits)?;
        let (mut store, loaded) = Self::open_image(
            namespace,
            Location::Direct(directory.as_ref(), DirectoryBarrier::Observe),
            limits,
            Some(selection),
            None,
            |image, selection| {
                let selection = selection
                    .ok_or_else(|| failure("object-selection-disabled", Error::Storage, None))?;
                image.decode(|source| {
                    let records = selection.decode(source)?;
                    Ok::<_, E>((records, decode(source)?))
                })
            },
        )?;
        let (records, body) = match loaded.body.transpose()? {
            Some((records, body)) => (records, Some(body)),
            None => (Vec::new(), None),
        };
        store.recover_selection(records, loaded.state.directory_sync)?;
        Ok((
            store,
            Loaded {
                state: loaded.state,
                body,
            },
        ))
    }

    fn open_image<T>(
        namespace: Namespace,
        location: Location<'_>,
        limits: Limits,
        selection: Option<selection::Selection>,
        anchor: Option<&continuity::Anchor>,
        read: impl FnOnce(
            OriginalImage<'_>,
            Option<&selection::Selection>,
        ) -> Result<(T, DirectorySync), Failure>,
    ) -> Result<(Self, Loaded<Option<T>>), Failure> {
        if namespace.uses_object_selection() != selection.is_some() {
            return Err(failure("namespace-layout", Error::InvalidInput, None));
        }
        if !(1..=Limits::MAX_BODY_BYTES).contains(&limits.body_bytes) {
            return Err(failure("limits", Error::Capacity, None));
        }
        let image_body_limit = limits.body_bytes
            + selection
                .as_ref()
                .map_or(0, selection::Selection::max_directory_bytes);
        let barrier = location.barrier();
        let opened = initialize::open(location, namespace, anchor)?;
        let writer_directory_sync = opened
            .directory
            .sync()
            .map_err(|error| os("writer-directory-sync", error))?;
        let mut directory_sync = opened.parent_sync.combine(writer_directory_sync);
        barrier.check(directory_sync, "open-directory-sync", Error::Unsupported)?;
        let mut store = Self {
            namespace,
            directory: opened.path,
            dir: opened.directory,
            dir_id: opened.directory_id,
            marker: opened.marker,
            lock: opened.writer,
            lock_id: opened.writer_id,
            image: None,
            pending: None,
            image_stamp: None,
            image_body_limit,
            selection,
            barrier,
            failure: None,
        };
        store.namespace_fence()?;
        let mut pending = None;
        for entry in store
            .dir
            .entries()
            .map_err(|error| os("enumerate-store", error))?
        {
            let name = entry.map_err(|error| os("enumerate-store", error))?;
            if [namespace.mark(), namespace.lock(), namespace.image()]
                .iter()
                .any(|known| name == OsStr::new(known))
            {
                continue;
            }
            if store.selection.is_some() && selection::ObjectName::parse(&name).is_some() {
                continue;
            }
            let recognized = name
                .to_str()
                .and_then(|name| name.strip_prefix(namespace.temporary()))
                .is_some_and(|suffix| {
                    suffix.len() == 16 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
                });
            if !recognized || pending.is_some() {
                return Err(failure("unknown-store-entry", Error::Storage, None));
            }
            let original = HeldFile::qualify(
                store
                    .dir
                    .open_file(&name)
                    .map_err(|error| os("open-pending", error))?,
                "pending-policy",
            )?;
            pending = Some((name, original));
        }
        let image_name = OsStr::new(namespace.image());
        let body = match store.dir.open_file(image_name) {
            Ok(file) => {
                let mut held = HeldFile::qualify(file, "image-policy")?;
                let header = image::Header::read(&mut held.file, namespace, image_body_limit)?;
                let stamp = header.stamp();
                if let Some(anchor) = anchor {
                    anchor.qualify_image(stamp)?;
                }
                let (body, image_sync) = read(
                    OriginalImage {
                        directory: &store.dir,
                        name: image_name,
                        file: &mut held.file,
                        header,
                    },
                    store.selection.as_ref(),
                )?;
                directory_sync = directory_sync.combine(image_sync);
                store.image_stamp = Some(stamp);
                store.image = Some(held);
                Some(body)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if anchor.is_some() {
                    return Err(failure(
                        "continuity-image-missing",
                        Error::Stale,
                        Some(error),
                    ));
                }
                None
            }
            Err(error) => return Err(os("open-image", error)),
        };
        barrier.check(
            directory_sync,
            "recovery-directory-sync",
            Error::Unsupported,
        )?;
        store.fence()?;
        let recovered = if let Some((name, original)) = pending {
            store
                .dir
                .remove_file(&name, &original.file)
                .map_err(|error| os("retire-pending", error))?;
            let retired_sync = store
                .dir
                .sync()
                .map_err(|error| os("sync-retired-pending", error))?;
            directory_sync = directory_sync.combine(retired_sync);
            barrier.check(directory_sync, "sync-retired-pending", Error::Unsupported)?;
            store.fence()?;
            1
        } else {
            0
        };
        let loaded = Loaded {
            state: OpenState {
                namespace,
                created_directory: opened.created,
                generation: store.generation(),
                recovered_temporaries: recovered,
                directory_sync,
            },
            body,
        };
        Ok((store, loaded))
    }

    pub(super) fn namespace_fence(&self) -> Result<(), Failure> {
        let verify = || {
            namespace::guard(&self.dir, self.namespace)?;
            self.dir
                .validate_private()
                .map_err(|error| os("directory-fence-policy", error))?;
            let selected =
                Directory::open(&self.directory).map_err(|error| os("directory-fence", error))?;
            if FileIdentity::of(self.dir.as_file()).map_err(|error| os("directory-fence", error))?
                != self.dir_id
                || FileIdentity::of(selected.as_file())
                    .map_err(|error| os("directory-fence", error))?
                    != self.dir_id
            {
                return Err(failure("directory-fence-lost", Error::OutcomeUnknown, None));
            }
            self.marker.validate("marker-fence")?;
            if private_single_file_identity(self.lock.as_file())
                .map_err(|error| os("lock-fence", error))?
                != self.lock_id
                || !self
                    .dir
                    .same_file(OsStr::new(self.namespace.mark()), &self.marker.file)
                    .map_err(|error| os("marker-fence", error))?
                || !self
                    .dir
                    .same_file(OsStr::new(self.namespace.lock()), self.lock.as_file())
                    .map_err(|error| os("lock-fence", error))?
            {
                return Err(failure("namespace-fence-lost", Error::OutcomeUnknown, None));
            }
            Ok(())
        };
        verify().map_err(|mut error: Failure| {
            error.exposure = Exposure::Unknown;
            error
        })
    }

    pub(super) fn fence(&self) -> Result<(), Failure> {
        let verify = || {
            self.namespace_fence()?;
            let named = self.dir.entry_info(OsStr::new(self.namespace.image()));
            match (&self.image, named) {
                (None, Err(error)) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                (Some(original), Ok(_)) => {
                    original.validate("image-fence-policy")?;
                    if self
                        .dir
                        .same_file(OsStr::new(self.namespace.image()), &original.file)
                        .map_err(|error| os("image-fence", error))?
                    {
                        Ok(())
                    } else {
                        Err(failure("image-fence-lost", Error::OutcomeUnknown, None))
                    }
                }
                (_, Err(error)) => Err(os("image-fence", error)),
                _ => Err(failure("image-fence-lost", Error::OutcomeUnknown, None)),
            }
        };
        verify().map_err(|mut error: Failure| {
            error.exposure = Exposure::Unknown;
            error
        })
    }
}
