//! Native private directory and persistent cooperating-writer fence.
use gnunet_native::filesystem::{
    BoundDirectory, Directory, EntryInfo, FileIdentity, PrivateFileSnapshot,
};
#[cfg(feature = "identity-store")]
use gnunet_native::{
    DirectorySync,
    filesystem::{WriterNamespace, publication},
};
use std::{ffi::OsString, fs::File, io, path::Path};

pub(super) trait Authority {
    fn directory(&self) -> &Directory;
    fn verify(&self) -> io::Result<()>;
}

impl Authority for BoundDirectory {
    fn directory(&self) -> &Directory {
        self.directory()
    }
    fn verify(&self) -> io::Result<()> {
        self.verify()
    }
}

#[cfg(feature = "identity-store")]
impl Authority for WriterNamespace {
    fn directory(&self) -> &Directory {
        self.directory()
    }
    fn verify(&self) -> io::Result<()> {
        self.verify()
    }
}

pub(super) struct Namespace<A> {
    authority: A,
    key: OsString,
}

impl Namespace<BoundDirectory> {
    pub(super) fn existing(path: &Path) -> io::Result<Self> {
        let key = path
            .file_name()
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "PILS key path has no filename")
            })?
            .to_owned();
        Ok(Self {
            authority: BoundDirectory::open(parent(path))?,
            key,
        })
    }
}

#[cfg(feature = "identity-store")]
impl Namespace<WriterNamespace> {
    pub(super) fn writer(path: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent(path))?;
        }
        #[cfg(windows)]
        gnunet_native::local_path::prepare_parents(
            path,
            gnunet_native::local_path::EndpointAccess::Owner,
        )?;
        let Namespace { authority, key } = Namespace::existing(path)?;
        let mut name = key.clone();
        name.push(".pils-lock");
        Ok(Self {
            authority: authority.lock_writer(name)?,
            key,
        })
    }

    pub(super) fn sync_key(&self, original: &File) -> io::Result<()> {
        self.authority.verify()?;
        publication::sync_original(self.authority.directory(), &self.key, original)
    }
    pub(super) fn sync(&self) -> io::Result<DirectorySync> {
        self.authority.directory().sync()
    }
    pub(super) fn publish(&self, seed: &[u8; 32]) -> io::Result<(File, DirectorySync)> {
        let directory = self.authority.directory();
        let fence = || self.authority.verify();
        #[cfg(target_os = "android")]
        let published = gnunet_native::filesystem::PrivatePublication::new(directory)?
            .publish_file(&self.key, seed, fence);
        #[cfg(not(target_os = "android"))]
        let published = publication::publish(
            directory,
            &self.key,
            seed,
            publication::Destination::Create,
            fence,
        );
        let published =
            published.map_err(|failure| io::Error::new(failure.cause.kind(), failure))?;
        Ok(published.into_parts())
    }
}

impl<A: Authority> Namespace<A> {
    pub(super) fn verify_key_name(&self, identity: FileIdentity) -> io::Result<()> {
        self.authority.verify()?;
        let named = self.authority.directory().entry_info(&self.key)?;
        if !matches!(named, EntryInfo::File(info) if info.identity == identity) {
            return Err(io::Error::other("PILS original named key changed"));
        }
        Ok(())
    }
    #[cfg(feature = "identity-store")]
    pub(super) fn verify_key_snapshot(
        &self,
        file: &File,
        snapshot: &PrivateFileSnapshot,
    ) -> io::Result<()> {
        self.authority.verify()?;
        snapshot.verify(self.authority.directory(), &self.key, file)
    }
    pub(super) fn confirm_key_read(
        &self,
        file: &File,
        snapshot: PrivateFileSnapshot,
    ) -> io::Result<PrivateFileSnapshot> {
        self.authority.verify()?;
        snapshot.confirm_read(self.authority.directory(), &self.key, file)
    }
    pub(super) fn open_key(&self) -> io::Result<File> {
        self.authority.directory().open_file(&self.key)
    }
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}
