//! Recovery, original-object fences and recognized pending-file retirement.
use super::*;
use gnunet_native::filesystem::publication;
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
        let body = self.header.load(self.file)?;
        let directory_sync = self.sync()?;
        image::verify(
            self.directory,
            self.name,
            self.file,
            self.header.bytes(),
            body.len(),
            |out| out.write_all(&body),
        )?;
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
        let (store, loaded) =
            Self::open_image(namespace, directory.as_ref(), limits, None, |image, _| {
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
        let (store, loaded) =
            Self::open_image(namespace, directory.as_ref(), limits, None, |image, _| {
                let directory_sync = image.sync()?;
                let body = image::decode(
                    image.directory,
                    image.name,
                    image.file,
                    &image.header,
                    decode,
                )?;
                Ok((body, directory_sync))
            })?;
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
            directory.as_ref(),
            limits,
            Some(selection),
            |image, selection| {
                let selection = selection
                    .ok_or_else(|| failure("object-selection-disabled", Error::Storage, None))?;
                let directory_sync = image.sync()?;
                let body = image::decode(
                    image.directory,
                    image.name,
                    image.file,
                    &image.header,
                    |source| {
                        let records = selection.decode(source)?;
                        Ok::<_, E>((records, decode(source)?))
                    },
                )?;
                Ok((body, directory_sync))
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
        directory: &Path,
        limits: Limits,
        selection: Option<selection::Selection>,
        read: impl FnOnce(
            OriginalImage<'_>,
            Option<&selection::Selection>,
        ) -> Result<(T, DirectorySync), Failure>,
    ) -> Result<(Self, Loaded<Option<T>>), Failure> {
        if namespace.uses_object_selection() != selection.is_some() {
            return Err(failure("namespace-layout", Error::InvalidInput, None));
        }
        if limits.body_bytes == 0
            || limits.body_bytes > 64 * 1024 * 1024
            || limits.body_bytes.checked_add(HEADER).is_none()
        {
            return Err(failure("limits", Error::Capacity, None));
        }
        let limits = Limits {
            body_bytes: limits.body_bytes
                + selection
                    .as_ref()
                    .map_or(0, selection::Selection::max_directory_bytes),
        };
        let opened = initialize::open(directory, namespace)?;
        let dir_id = FileIdentity::of(opened.directory.as_file())
            .map_err(|error| os("directory-identity", error))?;
        let lock_id = private_single_file_identity(opened.writer.as_file())
            .map_err(|error| os("writer-policy", error))?;
        let writer_directory_sync = opened
            .directory
            .sync()
            .map_err(|error| os("writer-directory-sync", error))?;
        let mut directory_sync = opened.parent_sync.combine(writer_directory_sync);
        let mut store = Self {
            namespace,
            directory: opened.path,
            dir: opened.directory,
            dir_id,
            marker: opened.marker,
            lock: opened.writer,
            lock_id,
            image: None,
            pending: None,
            generation: 0,
            limits,
            selection,
            failure: None,
        };
        store.namespace_fence()?;
        let mut recovered = 0;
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
            if !recognized || recovered != 0 {
                return Err(failure("unknown-store-entry", Error::Storage, None));
            }
            let pending = HeldFile::qualify(
                store
                    .dir
                    .open_file(&name)
                    .map_err(|error| os("open-pending", error))?,
                "pending-policy",
            )?;
            store
                .dir
                .remove_file(&name, &pending.file)
                .map_err(|error| os("retire-pending", error))?;
            let retired_sync = store
                .dir
                .sync()
                .map_err(|error| os("sync-retired-pending", error))?;
            directory_sync = directory_sync.combine(retired_sync);
            recovered += 1;
        }
        let image_name = OsStr::new(namespace.image());
        let body = match store.dir.open_file(image_name) {
            Ok(file) => {
                let mut held = HeldFile::qualify(file, "image-policy")?;
                let header = image::Header::read(&mut held.file, namespace, limits)?;
                let generation = header.generation();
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
                store.generation = generation;
                store.image = Some(held);
                Some(body)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(os("open-image", error)),
        };
        store.fence()?;
        let loaded = Loaded {
            state: OpenState {
                namespace,
                created_directory: opened.created,
                generation: store.generation,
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
